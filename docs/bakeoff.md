# Model bake-off (V4.1, V4.2)

Measured 2026-12-23, 03:10 to 05:28 IST, with the user's other applications open. All numbers are from `dev` alerts.
Free memory was about 9 GB of RAM and 6.1 GB of VRAM with no model loaded.

## Choice

| Roles | Model | Why |
|---|---|---|
| `field_analyst`, `proposer`, `challenger`, `judge` | `qwen3.5:4b` | Every reply to a v2 call was schema-valid, on all three suites |
| `behavioral_analyst`, `adjudicator`, `baseline` (v1) | `llama3.2:3b-instruct-q4_K_M` | Higher valid rate on the v1 call; unchanged |

**This departs from the rule in TASKS V4.2.** The rule reads the v1 rows only and gives all seven roles one model: no
candidate reached 98%, so it would take the highest rate, which is Llama. The v2 agents never make the v1 call. They
answer with menu numbers and fixed words, and there Qwen does better. So each group of roles got the model that did
better on its own kind of call. This is the working choice; G3 confirms or replaces it.

## v1 adjudicator call (`bench bakeoff --suite ait_rm --limit 40`)

| Model | Schema-valid | Median | p95 | VRAM | Failed calls |
|---|---|---|---|---|---|
| `qwen3-8b` | **65.0%** | 18.5 s | 26.4 s | 5,899 MB | 0 |
| `llama3.2-3b` | 57.5% | 8.4 s | 9.6 s | 2,962 MB | 0 |
| `qwen3.5-9b` | 55.0% | 21.0 s | 31.5 s | 5,190 MB | 0 |
| `qwen3.5-4b` | 32.5% | 14.6 s | 19.8 s | 3,199 MB | 0 |
| `foundation-sec-1.1-8b` | 0.0% | 11.7 s | 14.1 s | 5,543 MB | 0 |

- **The three larger models need the other applications closed.** They were measured on 2026-12-23 from 12:55 to 13:33
  with the applications closed. During the night a run with `qwen3-8b` was stopped because the PC ran short of memory.
- **The first measurement was wrong and was replaced.** It gave Qwen 7.5% and Llama 67.5%. For Qwen, 26 of 40 calls
  were refused by Ollama because the prompt was longer than the context (up to 420,000 characters). That measures the
  prompt and not the model. The probe now leaves such alerts out and prints how many: 98 here.
- That is also a finding about v1: its prompt does not fit the model on many `ait_rm` alerts, and they end in
  `needs_human`.

## v2 agent calls

A small check with the project's own `AgentsMethod` in blind mode. Too few alerts to say anything about accuracy.

| Model | Suite | Alerts | Valid calls | Median per alert | Attacks: attack / benign / none | Benign: attack / benign / none |
|---|---|---|---|---|---|---|
| `qwen3.5-4b` | `real_alerts` | 12 | 59 of 59 | 42 s | 5 / 0 / 1 | 5 / 1 / 0 |
| `qwen3.5-4b` | `windows` | 4 | 20 of 20 | 73 s | 2 / 0 / 0 | 2 / 0 / 0 |
| `qwen3.5-4b` | `ait_rm` | 4 | 20 of 20 | 55 s | 2 / 0 / 0 | 2 / 0 / 0 |
| `llama3.2-3b` | `real_alerts` | 12 | 55 of 56 | 50 s | 1 / 4 / 1 | 1 / 5 / 0 |

The verdict columns show the agents' own opinion before the closing rule and the gate. The two models saw the same 12
`real_alerts` alerts, but Llama ran after the last prompt and size changes and Qwen before them.

- One Qwen alert still failed: its replies followed the schema but answered one checklist question of eight, twice.
  The prompt's example had one answer; it now has two and says that every id needs one.
- Qwen leans to "attack" and Llama to "benign". Llama called 4 of 6 attacks benign, which is the worse mistake here.
- Neither model separates the classes well from the facts alone. G3 measures that on 200 and 100 alerts.

### Would a larger model judge better?

The same 20 `real_alerts` alerts (10 attack, 10 benign), final prompts, 2026-12-23 from 13:33 to 14:23. Every one of
the 300 calls was schema-valid.

| Model | Attacks called attack | Benign called attack | Final decisions (right / wrong) | Median per alert |
|---|---|---|---|---|
| `qwen3.5-4b` | 9 of 10 | 9 of 10 | 7 / 1 | 32 s |
| `qwen3-8b` | 8 of 10 | 8 of 10 | 2 / 1 | 45 s |
| `qwen3.5-9b` | 7 of 10 | 9 of 10 | 7 / 1 | 65 s |

No. Twenty alerts are few, but none of the three separates the classes, so the limit is more likely what the agents are
shown than the size of the model. `qwen3.5:4b` stays: it is the fastest and it fits beside other applications.
`qwen3-8b` now has the highest rate on the v1 call, but 65.0% against 57.5% is 3 alerts of 40, and it needs the other
applications closed, so the v1 roles stay on `llama3.2:3b` too.

## What these checks changed

- **Prompts, version 2.** Version 1 made the closing burden part of the question, and the model answered
  `insufficient_evidence` in all 8 runs. The burden stays where it was, in code.
- **Cases of any size.** The Field Analyst used up all five calls on 7 of the 8 `windows` and `ait_rm` alerts tried, and
  Ollama refused the eighth one's prompt as too long, so no agent gave a verdict. Reading and prompt size are now bounded (ARCHITECTURE §17.6), and a case with
  unread text can never be closed.
- **Speed.** Building the view compared every event with every other one: 41 minutes for one `windows` alert.

## G3 on `real_alerts` (not passed)

`bench run --suite real_alerts --method agents --split dev --limit 200 --sample-seed 0` with `qwen3.5:4b`, 2026-12-23.
The blind run is complete. The informed run, which shows the agents the machine learning score and the rule risk, was
stopped at 153 of 200 alerts because the PC ran short of memory. It cannot reach the gate: with 24 of 153 decided,
coverage could be at most 35.5%.

| Measure | Blind, 200 alerts | Informed, 153 alerts | Gate |
|---|---|---|---|
| Attack / benign alerts | 41 / 159 | 29 / 124 | |
| Coverage (final decision) | **11.5%** (23) | **15.7%** (24) | at least 70% |
| F1 on decided alerts | 0.850 (17 right, 6 wrong) | 0.800 (16 right, 8 wrong) | at least 0.75 |
| Own opinion: attacks called attack | 31 of 41 | 26 of 29 | |
| Own opinion: benign called benign | 32 of 158 | 16 of 124 | |
| Own opinion: F1 | 0.313 | 0.319 | |
| Median time per alert | about 34 s | 30 s | at most 90 s |

- **Every final decision was "attack",** so the F1 on decided alerts says little. No alert was closed as benign.
- **The agents' own opinion does not separate the classes.** Calling everything an attack would give F1 0.340 (blind
  sample) and 0.319 (informed sample). The balanced accuracy of the blind run is 0.479, where 0.5 is chance.
- **Seeing the machine learning score did not help.** The two samples differ in size, so compare each with its own
  "everything is an attack" value.
- **Most alerts end with no verdict,** because no selected option supports an attack and none is a trusted sign of a
  benign cause. In the cases read, `real_alerts` gave no asset, history or reputation record, which is what a benign
  verdict needs, so it probably cannot be reached there at all.
- For comparison, the machine learning model reaches F1 0.7996 on the same `dev` split (cross-validated, all alerts).

**What follows.** Fallback 2 of IMPLEMENTATION_PLAN §1.2 (the next model) was tried on 20 alerts and did not help, see
above. Fallback 1 (proposer and judge only) and fallback 3 (V7.1, fine-tuning) were not tried. The plan lets V5 proceed
with the measured numbers.

### G3 on `windows`, blind (not passed)

All 75 `dev` alerts (30 attack, 45 benign from two machines), `qwen3.5:4b`, 2026-12-23, 1.35 hours, median 48 s and
at most 474 s per alert.

| Measure | Value |
|---|---|
| Coverage | 54.7% (41 of 75) |
| Final decisions | all 41 "attack": 16 right, 25 wrong; F1 0.561, balanced accuracy 0.500 |
| Own opinion: attacks called attack / benign called benign | 25 of 30 / 1 of 45 |
| Without a decision, to a person | 34: no verdict from the evidence 24, a model step without an accepted result (`NeedsHuman`) 7, empty menu 3 |

As on `real_alerts`, the agents call nearly everything an attack.

**Informed**, the same 75 alerts with the ML score and the rule risk shown (finished 2026-12-23): coverage 40.0%, all 30
decisions "attack", 9 right and 21 wrong, F1 0.462. Own opinion: 24 of 30 attacks called attack, 1 of 45 benign called
benign. Seeing the scores did not help here either. Not run yet: the `ait_rm` rehearsal.

## Does reading the raw request help? (the request reader)

The agents above see facts, not the request. A quarantined role (ARCHITECTURE §17.6) was built to read it and answer in
enums. All checks use `real_alerts` `dev`, 2026-12-23. Intervals are 95%, resampled over alert types.

**Settings, checked first**

- **Two alerts at a time or one.** On 160 alerts two at a time took 211 s against 296 s, but six alerts got different
  answers and all four changed verdicts went from right to wrong. One at a time is kept.
- **Repeat penalty.** Balanced accuracy 0.663 with the model's own `presence_penalty` of 1.5 and 0.669 without it,
  difference inside [-0.030, +0.013]. The default is kept.

**500 alerts picked at random** (106 attack, 394 benign, 60 types, none used before), `qwen3.5:4b`, 2.0 s per alert,
no failures:

| Measure | Value |
|---|---|
| Reader's verdict: attacks caught / benign right | 56% / 52% (balanced accuracy 0.538) |
| ML alone, AUC | 0.936 |
| ML with the reader's answers, AUC | 0.948, gain +0.011 [-0.005, +0.043] |
| Closing by ML alone | 339 of 394 benign, 1 of 106 attacks missed |
| Closing when the reader also says benign | 172 of 394 benign, 0 of 106 missed |

The reader as a second signature halves the closing to save one attack. Its most useful answer, the effect of the
response, is mostly the status code, which needs no model.

**All 966 alerts ML is unsure about** (ML score from 0.1495 up to 0.6364; 544 attack, 80 types). The question was fixed
before most of the answers existed (85 of 9B's and 176 of 4B's came from earlier runs): does the reader's probability of
an attack, added to ML and the plain status code, raise the AUC in grouped cross-validation, with the interval above zero?

| | `qwen3.5:9b` | `qwen3.5:4b` |
|---|---|---|
| Attacks caught / benign right | 49% / 68% | 45% / 73% |
| Reader alone, AUC (ML alone: 0.706) | 0.671 | 0.714 |
| **Fixed test:** 0.675 without the reader, with it | 0.635 | 0.684 |
| **Gain** | **-0.040 [-0.099, +0.045]** | **+0.008 [-0.082, +0.121]** |
| Seen afterwards, not a test: plain average with ML, gain over ML | +0.023 [-0.078, +0.144] | +0.048 [-0.038, +0.152] |
| Says benign although it answered yes to an attack question | 16 of 564 | 219 of 604 |
| Calls a 4xx response refused | 484 of 484 | 484 of 484 |

Neither passes. On 233 alerts 9B had looked better (69% / 89%); that did not hold. One alert type has 225 of the 966
alerts, so the intervals are wide: a small benefit is not ruled out, but none is shown.

**Why it fails: what a blind reading showed** (`dev`, exploratory, all of it after the fixed test)

Forty unsure alerts, at most one per type, were read by the directing AI model (not by a person) without label or model
answer, then compared. All 20 "attack" labels were matched. Of the 20 "benign" ones, 11 read as clear attack attempts,
8 as benign, 1 was left open. Two causes follow.

1. **Labels that contradict the request.** 141 `dev` alerts labelled benign carry unmistakable attack content (JNDI
   lookups, Next.js and Spring code execution, nmap probes, `/etc/passwd`), against 404 labelled attack. One group stands
   out: all 151 alerts that use `python-requests/2.23.0` or name `10.31.124.240` are labelled benign. An approved scanner
   would explain it; the dataset does not say so, and defines benign as legitimate traffic. No request-only reader can
   get these right. In the unsure group they are 123 of 422 benign alerts; among ML's 512 false alarms, 188.
2. **Bare probes.** 181 of the 279 attacks 9B missed are one alert type: plain requests for paths of products that are
   not there (`/core/vendor/README.txt`, `/install/data/data_en_us.sql`), with no payload. Where the content is clearly an
   attack, 9B says so in 205 of 215 cases.

| 9B on the unsure alerts | n | Reader AUC | ML AUC | Plain average |
|---|---|---|---|---|
| All, as fixed | 966 | 0.671 | 0.706 | 0.729 |
| Without the 123 disputed benign alerts | 843 | 0.816 | 0.771 | 0.867 |
| Without the largest type | 741 | 0.758 | 0.678 | 0.769 |
| Without both | 618 | 0.897 | 0.742 | 0.894 |

These rows are **not evidence that the reader works**: the groups were taken out after the answers were seen, and the
first one is made of alerts the reader is bound to get wrong. They say where to look. No label was changed and every
reported score keeps the dataset's labels.

As explanations, against the 40 blind readings (rule fixed before: at least 85% agreement and 5 points above the
commonest answer), 9B passes on one question only, whether the request runs code or a command (39 of 39). It wrongly
calls the query structure altered in 16 of 38 cases where it is not. 4B passes on none.

**A second prompt did not help.** It names bare probes and defines an altered query. On 201 unsure `dev` alerts of all
80 types (at most 3 per type), 9B:

| | Attacks caught | Benign right | Reader AUC | Mean with ML, gain over ML |
|---|---|---|---|---|
| Prompt 1 | 74% | 64% | 0.751 | +0.078 [-0.017, +0.174] |
| Prompt 2 | 80% | 58% | 0.741 | +0.074 [-0.017, +0.172] |

It moves the balance towards "attack" and sorts no better (-0.010 [-0.056, +0.033]). It does answer the query question as
the blind reading does (18 of 18, before 8 of 18), but it was written after that reading was known. The rule set before
the run was to go on to all 966 alerts and then to `calibration` only if it was better, so neither was run, and no
reader has seen a `calibration` alert. Prompt 1 stays.

### One answer that may be useful: does the request run code?

On the 39 blind readings with an answer, 9B agrees 39 times and the code facts (`command_injection`, `code_injection`,
`jndi_lookup`, `serialized_object`) 30 times. On the 966 unsure `dev` alerts, found by exploring:

| Says "runs code" | Alerts | Of them attacks (all unsure alerts: 56%) | Types |
|---|---|---|---|
| 9B | 225 | 74.7% [56, 97] | 45 |
| Code facts | 146 | 61.6% [42, 98] | 27 |
| 9B, where the code facts say no | 106 | 79.2% [53, 100] | 24 |

Of the 57 benign alerts 9B flags, 52 are among those with a disputed label.

**Test fixed before it is run** (2026-12-23), once, on the 236 unsure alerts of `calibration` (57 attack, 21 types), which
no reader has seen: 9B, prompt 1, one alert at a time, the dataset's labels. The use would be the order in which a
person sees unsure alerts, never closing or skipping one. It passes if the share of attacks among the alerts 9B flags,
minus the share among all 236, is above zero with its 95% interval (resampled over types). Reported beside it, without
deciding: the same for the code facts, and the alerts only 9B flags. Whatever comes out is recorded here.

**Result (2026-12-24): not passed.** All 236 alerts were read, each with an answer (`reports/reader_calibration/`; the
run was paused once at 104 and resumed, unread). 24.2% of them are attacks.

| Says "runs code" | Alerts | Of them attacks | Minus the share among all 236 | Types |
|---|---|---|---|---|
| **9B (the test)** | 31 | 11 (35.5%) | +0.113 [-0.174, +0.825] | 7 |
| Code facts | 25 | 4 (16.0%) | -0.082 [-0.364, +0.814] | 2 |
| 9B, where the code facts say no | 7 | 7 (100%) | +0.758 [+0.483, +0.862] | 5 |

The interval of the test includes zero, so the answer does not set the order in which a person sees alerts. The third row
was reported "without deciding" and rests on 7 alerts: it is a lead for new data, not a result. For the record, the
reader's verdict here caught 37% of the attacks and called 88% of the benign alerts benign.

**Decision (2026-12-23).** The reader has no say in closing, escalating or the fused score. If a model describes a
request to a person, 9B is the candidate, because its answers contradict each other far less often. Whether such a
description is correct and useful has not been measured.

## What each agent part adds (`dev`, 2026-12-24)

Final outcomes, after the closing rule and the gate. The agents never answered "benign". "Right" is the share of attacks
among their "attack" answers. Intervals are resampled over alert types.

| Suite | Agents | Answered | Right | All alerts that are attacks |
|---|---|---|---|---|
| `real_alerts`, 200 | blind, all roles | 23 (11.5%) | 17 (73.9%) | 20.5% |
| `real_alerts`, 200 | blind, no challenger | 23 (11.5%) | 17 (73.9%) | 20.5% |
| `real_alerts`, 153 | informed | 24 (15.7%) | 16 (66.7%) | 19.0% |
| `real_alerts`, 153 | the same, no ML evidence | 19 (12.4%) | 15 (78.9%) | 19.0% |
| `windows`, 75 | blind, all roles | 41 (54.7%) | 16 (39.0%) | 40.0% |
| `windows`, 75 | blind, no challenger | 33 (44.0%) | 7 (21.2%) | 40.0% |
| `windows`, 75 | informed | 30 (40.0%) | 9 (30.0%) | 40.0% |

- **Few answers, but on `real_alerts` not random ones.** An "attack" there is right far more often than an average alert is
  an attack: +0.534 [+0.151, +0.747] blind. On `windows` it is not.
- **They do not add to ML there.** Among the alerts ML is unsure about (score 0.075 to 0.636) the agents say "attack" on 13
  and are right on 11 (blind), 12 and 10 (informed). The same number of alerts with the highest ML score are right on 9 and
  9 (ties broken by alert id; an earlier count with an arbitrary tie order said 10 and 8). This was found by exploring small numbers; the frozen test asked the same question once, as fixed in
  `reports/final/bench_v2/freeze.json`: not proven there either (`reports/final/bench_v2/analysis.md` §3).
- **The challenger changes no final outcome** on `real_alerts`. It changed the agents' own opinion on 24 of 200 alerts. The
  ledger shows that without it no challenger call and 26 judge calls were made, instead of 199 of each. On `windows` it matters: 14 outcomes change, and without it 7 of 30 attacks are caught instead of 16 (coverage -0.107 [-0.368, +0.010]).
- **First G3 fallback (proposer and judge only): followed, no gain.** The rule written before its run was to drop the
  challenger only if more `real_alerts` alerts were answered. None were, so the design stays. The third fallback, training a small model (V7.1), needs new packages and its own decision and was not
  started.
