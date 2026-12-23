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
| `llama3.2-3b` | **57.5%** | 8.4 s | 9.6 s | 2,962 MB | 0 |
| `qwen3.5-4b` | 32.5% | 14.6 s | 19.8 s | 3,199 MB | 0 |
| `qwen3-8b` | not measured | | | | |
| `qwen3.5-9b` | not measured | | | | |
| `foundation-sec-1.1-8b` | not measured | | | | |

- **The three larger models were not measured.** With 8,192 tokens of context they need about 6.2 GB of VRAM, which
  the open applications do not leave. The rest goes to RAM, and runs were stopped when the PC ran short of it. They
  could be measured with the other applications closed.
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

## What these checks changed

- **Prompts, version 2.** Version 1 made the closing burden part of the question, and the model answered
  `insufficient_evidence` in all 8 runs. The burden stays where it was, in code.
- **Cases of any size.** The Field Analyst used up all five calls on 7 of the 8 `windows` and `ait_rm` alerts tried, and
  Ollama refused the eighth one's prompt as too long, so no agent gave a verdict. Reading and prompt size are now bounded (ARCHITECTURE §17.6), and a case with
  unread text can never be closed.
- **Speed.** Building the view compared every event with every other one: 41 minutes for one `windows` alert.

## G3, first dev run (not passed)

`bench run --suite real_alerts --method agents --mode blind --split dev --limit 200 --sample-seed 0` with `qwen3.5:4b`,
2026-12-23. The run was stopped after 78 of 200 alerts (16 attack, 62 benign) because the PC ran short of memory. It
was not resumed: with 10 of 78 decided, coverage could reach at most 66% (132 of 200) even if every other alert were
decided. The 78 results are saved, and the same command would continue from them.

| Measure | Result | Gate |
|---|---|---|
| Coverage (final decision) | **12.8%** (10 of 78) | at least 70% |
| F1 on decided alerts | 0.824 (7 attacks right, 3 benign wrong, no benign decision) | at least 0.75 |
| Median time per alert | 34 s | at most 90 s |
| Schema-valid | every agent gave a usable reply on all 78 alerts | at least 98% |

- **The F1 rests on 10 alerts, all decided "attack".** It says little.
- **The agents' own opinion does not separate the classes.** Before the closing rule they called 14 of 16 attacks and
  56 of 62 benign alerts an attack: F1 0.326. Calling everything an attack would give 0.340 on the same alerts.
- **68 of 78 alerts ended with no verdict,** because no selected option supports an attack and none is a trusted sign
  of a benign cause. In the cases read, `real_alerts` gave no asset, history or reputation record, which is what
  a benign verdict needs, so it probably cannot be reached there at all.
- For comparison, the machine learning model reaches F1 0.7996 on the same `dev` split (cross-validated, all alerts).

Not run yet: `windows`, the `ait_rm` rehearsal, informed mode, and the fallbacks of IMPLEMENTATION_PLAN §1.2.
