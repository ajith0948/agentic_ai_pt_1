# WARDEN — plan to reach real, measured accuracy

Date: 2026-11-11. Status: research finished, nothing implemented. This document is research and a
plan only. It changes no code, config or data.

The problem statement does not change: autonomous, injection-safe SOC alert triage with a hybrid of
rule-based detection, ML and a multi-agent investigation running on a local Ollama model.

Every number in sections 3 and 6 that is not marked "measured here" comes from published work or
is an estimate. None of them is a WARDEN result. WARDEN has no real accuracy figure today.

> **This document is the research background. The plan to build from is in the seven project
> documents:** README (overview), REQUIREMENTS §10, ARCHITECTURE §17, FILE_STRUCTURE §B,
> IMPLEMENTATION_PLAN Part 1, TASKS Part V and TECH_DECISIONS ADR-022 to ADR-029. Where this
> document and those disagree, those win. Three things changed after it was written: the project
> is local-only with no cloud arm, a real-world track now leads the benchmark (section 5), and the
> safety bound is stated as a missed-attack rate (Phase 5).

---

## 1. Decisions (resolved 2026-11-11)

| # | Decision | Your answer | Where it is recorded |
|---|---|---|---|
| 1 | Local-only multi-agent, or also a cloud comparison arm? | Local only. No cloud arm of any kind. | ADR-022 |
| 2 | Download the two AIT scenarios (7.1 GB and 10.0 GB) and the Windows benign baseline (0.6 GB)? | Yes. Done and verified on 2026-11-11; the archives are kept, not deleted. | ADR-023, TECH_DECISIONS §4.1 |
| 3 | Rewrite the scope lines that still said "no local models" and "implementation not started"? | Yes. Done in README and REQUIREMENTS. | README §4, REQUIREMENTS §1 |
| 4 | What happens to the 80% synthetic dashboard? | Replace it with measured results. | ADR-029, task V6.4 |
| 5 | Added by you afterwards: results must come from real-life data, not generated data. | A real-world track leads the benchmark; no synthetic data in any result. | ADR-023, REQUIREMENTS §10.2 |

---

## 2. What is actually wrong (measured in this repo on 2026-11-11)

| Area | Finding | Evidence |
|---|---|---|
| Data volume | 1,322 events and 46 alerts in total. | `data/warden.sqlite`: 688 Sysmon events from 3 attack sample files, 634 SSH lines from one LogHub file. |
| Benign data | There is no genuinely benign Windows event in the store. Every Windows event comes from an attack sample. | `events.source_file` lists only `PanacheSysmon_vs_AtomicRedTeam01.evtx`, `DE_sysmon-3-rdp-tun.evtx`, `rundll32_cmd_schtask.evtx`. |
| Labels | The two human reviewers agree on 5 of 17 alerts, Cohen's kappa -0.057 (worse than chance). | `data/bench/review_candidates_merged.csv`; every note is the same text per reviewer. |
| Labels | `config/dataset_labels.yaml` marks LogHub as benign, but `OpenSSH_2k.log` is internet brute-force traffic. 29 of 46 alerts come from it. | 383 `failure` and 250 `invalid_user` results against 1 `success` in the ML training record. |
| ML | Unsupervised Isolation Forest on single events, structure-only features, trained on a store that is almost all attack traffic. It flags nothing and does not separate classes. | `src/warden/ml/features.py`, `data/ml/ml_runs.jsonl`; earlier synthetic run: scores 0.56 to 0.64 for both classes, 0 of 70 events flagged. |
| Multi-agent model | All three roles use `llama3.2:3b-instruct-q4_K_M`. | `config/models.yaml`. |
| Multi-agent outcome | Every recorded real case ends in `human_verification_required`. No verdict is ever produced. | `data/final_outcomes.jsonl` (7 of 7), `data/cases/*.json` ("citation verification could not be fixed within the retry budget"). |
| Multi-agent speed | 90 to 260 seconds per alert, with 60 to 70 seconds in each privileged call. | `data/run_history.jsonl`, case `timings`. |
| Information bottleneck | The adjudicator never sees a command line, URI or user agent. It sees only enum tags written by the same 3B model. | `src/warden/agents/privileged_view.py`, `src/warden/models/field_analysis.py`. |
| Hardware | Ryzen 9 9955HX, 16 GB RAM, RTX 5070 Laptop with 8 GB VRAM. Free RAM was 0.7 GB when checked. Two earlier benchmark runs were killed for low memory. | Measured with `nvidia-smi` and CIM on 2026-11-11. |

Three root causes follow from this:

1. **There is no test set.** Accuracy cannot be measured, good or bad, without balanced, trustworthy
   labels. This is the first thing to fix, and it needs no new algorithm.
2. **The ML method answers the wrong question.** "Is this event structurally unusual in a pile of
   attack logs" has no relation to "is this alert an attack".
3. **The agent design asks a 3B model to do the one thing small models cannot do**: write exact
   citation ids from memory, from second-hand enum tags, with identical retries.

---

## 3. What published work says is achievable

| Approach | Result | Source |
|---|---|---|
| Supervised ML on labelled command lines (random forest, hand-built features) | F1 0.95, 5-fold | Adobe LotL classifier [1] |
| Supervised ML plus active learning on LOLBin commands | F1 0.96; above 0.97 precision and recall from about 160 labels | Microsoft LOLAL [2] |
| Supervised process-event classifier (n-gram features, boosted trees) | 98% true-positive rate on its test set | Elastic ProblemChild [3] |
| ML triage on Microsoft GUIDE (1M incidents) | macro-F1 0.87 baseline; 0.91 to 0.93 in community reproductions | [4] |
| Linear SVM against 8 LLMs on 178 labelled alerts | The SVM had the highest binary F1 | Rieger et al. 2026 [5] |
| 16 LLMs, single prompt, 8,322 enterprise alerts | Mean F1 0.71, mean false-positive rate 44% | SecAlertBench [6] |
| Multi-agent triage (CORTEX) | Actionable F1 0.78 against 0.66 single-agent | [7] |
| Five standard agent patterns on 1,247 alerts (Alert-Bench) | F1 0.37 to 0.74; every one missed at least 40% of attack alerts | Tsegai et al. 2026 [8] |
| Structured propose / challenge / judge agents (AIDA), same alerts | F1 0.958 with GPT-4.1; **0.952 with open-weight Qwen3.5 9B** | [8] |
| Same structure with Llama 3.1 8B | F1 about 0.10 (secondary source) | [9] |
| LoRA fine-tuned small models (1.5B to 3.8B) on log-chunk classification | Accuracy about 8% before, 90 to 97% after | Hutchins et al. 2026 [10] |
| Dual-threshold conformal deferral for alert triage | 73.7% of decisions automated at 1% error budgets | Sahin and Mert 2026 [11] |

What this means for WARDEN:

- A properly framed supervised ML model is the cheapest route to 85% or better. It should carry
  most of the discrimination.
- Old small models collapse, but a current 9B model with the right structure matched GPT-4.1 on one
  benchmark. Model choice and structure matter more than size. That benchmark was built from
  AIT-LDSv2, a dataset WARDEN's own loaders (Apache access, auth logs) can read.
- The AIDA result is one paper, not independently replicated, and its agents read raw logs.
  WARDEN's privileged model may not. Expect less than 0.95.
- High accuracy on automated decisions is obtained by deferring uncertain alerts to a human and
  reporting both accuracy and the share automated. WARDEN already has `needs_human`; it needs to be
  calibrated and measured, not removed.

---

## 4. The solution

One shared evidence layer feeds all three methods, and a calibrated gate combines them.

```
logs -> normalise + provenance tiers (unchanged)
     -> L1 rules: Sigma + threshold detectors -> alerts + rule risk score
     -> L2 typed facts: deterministic parsers turn each alert into closed-vocabulary facts
     -> L3 ML: calibrated gradient-boosted model over facts + text n-grams + benign-novelty score
     -> L4 agents: proposer -> challenger -> judge, choosing from code-built claim menus
     -> L5 fusion: stacked score + conformal thresholds -> auto-close / escalate / human
     -> ledger, citations, policy gate, mock actions (unchanged)
```

What stays: provenance tiers, injection sentinel, Dual-LLM boundary, citation verifier, evidence
score and policy gate, signed approvals, hash-chained ledger, mock response, fail-closed behaviour.

What changes:

| Layer | Today | Proposed |
|---|---|---|
| Benchmark | 46 alerts, unusable labels | WARDEN-Bench v2: labels by construction, two tracks, frozen grouped splits (section 5) |
| Rules | An alert is "detected", full stop | Rule risk score: severity weight plus correlation of distinct rules and tactics on one entity, threshold tuned on dev |
| Facts | Enum tags from a 3B model | Deterministic parsers producing enums, booleans and bucketed counts; the LLM only handles what the parsers cannot |
| ML | Unsupervised, per event, structure only | Supervised, per alert, content-aware, calibrated; novelty score trained on benign data only, used as one feature |
| Agent model | `llama3.2:3b` | Chosen by a measured bake-off; lead candidate `qwen3.5:9b` |
| Agent output | Free-written claims with ids | Selection from numbered claim menus and enum checklists |
| Agent structure | Analyst then adjudicator, same-context retries | Proposer, independent challenger, judge; higher burden for closing than for escalating |
| Combination | Fixed rule: agent decides unless both others disagree | Stacked score, then conformal dual thresholds with a human band |

### 4.1 Typed facts (the piece that unlocks both ML and the agents)

Deterministic code reads T1/T2 text and emits only closed-vocabulary values. Examples:

- Process: binary class from an allowlist (certutil, bitsadmin, regsvr32, ...; anything else is
  `other`), flags from a per-binary allowlist, encoded payload present, external URL or IP present,
  target path class (system, temp, appdata, startup), parent class (office app, browser, service,
  management agent), parent-child pair id from an allowlist.
- Auth: failures, distinct users, invalid users, success after failures, source internal or
  external, duration, all bucketed.
- Web: status mix, request rate bucket, URI class (traversal, SQL injection, scanner path, upload,
  PHP under uploads), user-agent class.

Rule: no substring of untrusted text ever appears in a fact. That keeps CLAUDE.md rule 1 intact,
because a fact is the same kind of object as a `FieldAnalysis` enum, produced by code. It also
removes most Field Analyst calls, which took up to 231 seconds on one 73-field alert.

### 4.2 ML detector v2

- Unit: the alert. Features: facts, hashed character n-gram TF-IDF of command line, URI and user
  agent (content goes to the ML model only, never to an LLM), counts in the context window, rule
  metadata, and a novelty score.
- Novelty: the existing Isolation Forest retrained on benign events only, aggregated to the alert.
  Reported alone as the unsupervised baseline and used as a feature.
- Models: logistic regression as the linear baseline, and scikit-learn's
  `HistGradientBoostingClassifier` as the main model. Both are already installed, so no new
  dependency. LightGBM only if needed, with an ADR.
- Validation: grouped folds by scenario or source file, never random rows. Calibrate probabilities
  on a separate calibration split.
- Shortcut probe: a model given only environment columns (host, user, hour) must not beat about
  60%. If it does, those columns are banned. This matters on the Windows track, where malicious and
  benign logs come from different machines.

### 4.3 Multi-agent v2

- **Model bake-off first.** 40 dev alerts across candidates that fit 8 GB VRAM: `qwen3.5:9b`
  (6.6 GB download, tight), `qwen3:8b` (about 5 GB), `qwen3.5:4b` (about 3.4 GB),
  Foundation-Sec-8B-Instruct at Q4 (about 4.9 GB, community GGUF, verify the exact tag), and
  `llama3.2:3b` as the current baseline. Measure schema-valid rate, accuracy, seconds per alert and
  VRAM. Use one model for all roles so nothing swaps in and out of VRAM. The model id goes only in
  `config/models.yaml`.
- **Select, don't generate.** Code builds a numbered menu of candidate claims: each evidence item
  or fact paired with techniques from the rule's tags, the behaviour map and the retrieved KB chunk
  ids. The adjudicator returns menu numbers, a stance enum and a verdict enum. A citation can then
  only be one that exists. The verifier still runs unchanged.
- **Checklists per alert family.** Enum answers (yes, no, unknown), each tied to a fact or evidence
  id, before the verdict. Prompts live in `prompts/`.
- **Proposer, challenger, judge.** The challenger gets the proposed decision and the evidence in a
  fresh context, not the proposer's reasoning. The judge may request one more gather round from the
  fixed tool menu. Closing an alert as benign needs a trusted benign anchor (already FR-AGT-08) and
  no unexplained malicious fact. Cap of 5 LLM calls per alert.
- **Empty search is not evidence.** A tool call that returns no records is recorded as "no data"
  and cannot support a benign claim. Alert-Bench found agents dismissed 88% or more of attack
  alerts after empty searches.
- **Retries must differ.** A retry uses the verifier's errors or a different seed. Identical
  temperature-0 retries were measured here to replay the same failure three times.
- **Abstention is explicit.** `insufficient_evidence` routes to a human and is counted as an
  abstention, never as a correct answer.
- Two evaluation modes: blind (no ML score in the evidence, for the per-method number) and informed
  (ML score and top facts supplied as evidence, the hybrid mode).

### 4.4 Fusion and the deferral gate

- Stacking: logistic regression over rule risk score, calibrated ML probability, agent verdict,
  stance counts, checklist answers and agreement flags, fitted on dev with nested cross-validation.
  Compare against the current fixed rule.
- Dual-threshold split conformal on the calibration split: below the lower threshold auto-close
  (bounded missed-attack rate), above the upper threshold auto-escalate (bounded benign escalation),
  the middle goes to a human. About 50 lines of numpy, no new dependency.
- The conformal thresholds are an extra condition on `auto_close`. They never loosen the existing
  evidence-score rules.
- For runtime, production mode runs the agents only on alerts in the uncertain ML band. Evaluation
  still runs them on every test alert.

---

## 5. WARDEN-Bench v2

Labels come from how the data was produced, so no human labelling is needed for the headline sets.

> **Superseded in part by `docs/BENCH_V2_DATA_FINDINGS.md`**, written after the data was downloaded and opened. In short: SecAlertBench (`real_alerts`) is the primary suite and its test split is the headline; the real server logs (`real_web`) have only heuristic labels and are reported as counts with a two-reviewer precision sample; each AIT scenario contains a single three-minute attack, so AIT is used for tuning and step coverage and cannot train or calibrate a model. The text below is kept as the original reasoning.

### Track R: real-world (added 2026-11-11)

- `real_web`: the Web Server Log Dataset (Zenodo 20001206, MIT). Access and auth logs from two
  real organisations, with real reconnaissance, real exploitation attempts and one real
  privilege-escalation incident. Its ground truth is a set of YAML pattern rules. It is used for
  testing only and never trained on.
- `real_alerts`: SecAlertBench, 8,322 alerts from three enterprises' production SOCs (2,496 attack,
  5,826 non-attack). No licence is stated, so it is used locally and never redistributed.
- Own-environment shadow run: WARDEN reads the user's own exported logs, takes no action, and writes
  a review sheet for two reviewers.
- Optional: Microsoft GUIDE (1M real incidents) as an ML-only check.
- Limit to state in the report: `real_web` labels are pattern rules, as our detectors are, so
  agreement on that suite is partly circular. `real_alerts` and the shadow review are the
  independent evidence.

Tracks L and W below are now the supporting tracks. Track L (a testbed) is where models are trained
and calibrated; it is real software producing real logs, with scripted users.

### Track L: Linux web and auth (originally planned as the headline; now a supporting track)

- Source: AIT Log Data Set v2 [12], scenario `russellmitchell` (7.1 GB zip, 14 GB unpacked). Benign
  simulated users for four days, then a labelled multi-step attack (scans, WPScan, dirb, webshell
  upload, privilege escalation, exfiltration) in the same network.
- Extract only Apache access logs, `auth.log`, the matching `labels/` files, `servers.yml`,
  `dataset.yml` and the attacker timeline. Keep the zip until the suite is frozen.
- Label rule: an event is attack-related if its file and line number appear in `labels/`. An alert
  is attack-related if any trigger event is. Keep the attack step name for per-step recall.
- Second scenario `santos` (10 GB), processed the same way, is the out-of-environment test set.
- Benign and attack traffic share one environment, so a model cannot win by recognising the host.
- For scale: Alert-Bench drew 1,247 alerts (225 attack, 1,022 benign) from this same scenario with
  Wazuh rules.
- Fallback if WARDEN's own detectors yield too few benign alerts: import the published Wazuh alerts
  for the same scenario from the AIT Alert Data Set [13].

### Track W: Windows endpoint

- Malicious: Sigma's `regression_data` samples, 197 EVTX files already inside the pinned archive
  `data/raw/sigma/sigma-r2026-07-01.zip` (measured here); the full EVTX-ATTACK-SAMPLES repo;
  selected Splunk attack_data technique folders; OTRF atomics. The technique for each file is read
  from dataset metadata and recorded in `config/dataset_labels.yaml`, never guessed.
- Benign: NextronSystems evtx-baseline [14], the goodware logs SigmaHQ uses for false-positive
  testing (`win10-client.tgz` is 67.6 MB; all baselines 592 MB). Win10 for training, Win11 and
  Server 2022 held out. Optional: a Sysmon capture from your own machine for hard negatives.
- Benign alerts: run the curated rules plus Sigma's 129 Windows threat-hunting rules and
  lower-severity rules over the baseline. Sigma's own `known-FPs.csv` (78 entries) lists rules
  known to fire there.
- Caveat 1: Sigma regression samples match their own rule by construction, so they flatter rule
  recall. Rule recall is reported on the independent attack sets only.
- Caveat 2: malicious and benign logs come from different machines. Mitigations: no host, user,
  time or id features; leave-one-source-out folds; the shortcut probe in 4.2.

### Rules for both tracks

- Fix the LogHub label: drop `OpenSSH_2k` from accuracy sets (keep it for demos).
- Splits by scenario or source file: dev (tuning), calibration (thresholds), test (frozen, run
  once).
- Target at least 150 attack and 150 benign alerts in each test set. At n = 300 and 80% accuracy
  the 95% interval is about plus or minus 4.5 points.
- Report accuracy, balanced accuracy, precision, recall, F1 on the attack class, MCC, the confusion
  matrix, coverage (share not sent to a human), and bootstrap intervals clustered by scenario.
- Binary target: attack-related against benign. `suspicious` counts as attack-related.

---

## 6. Targets (estimates, to be replaced by measurements)

| Method | Headline metric | Accept at | Realistic range | Basis |
|---|---|---|---|---|
| Rule risk score alone | Balanced accuracy | 0.60 | 0.65 to 0.80 | Rules are tuned for recall; alert streams are mostly benign |
| ML v2 | F1, attack class | 0.80 | 0.85 to 0.95 same environment; 0.75 to 0.90 across environments | Published 0.95+, discounted for grouped splits |
| Multi-agent v2, local model | F1 on decided alerts, with coverage | 0.70 at 70% coverage | 0.75 to 0.90 | AIDA reached 0.95 with raw-log access; WARDEN's privileged model sees facts only |
| Hybrid with deferral | Accuracy on automated decisions | 0.90 at 60% automated | 0.90 to 0.97 | Thresholds trade automation for accuracy |

I cannot promise these. The plan has a gate after each phase so a miss is found early, with a
named fallback.

---

## 7. Phased plan

The task-level version of this plan, with one model named per task (Opus 5.5, Sonnet 5.5 or
Haiku 5.5), is TASKS Part V. The phases below are the outline it was built from.

How to use Opus and Sonnet: Opus takes decisions that are expensive to get wrong (benchmark design,
leakage, security boundary, prompts, schemas, analysis). Sonnet takes well-specified building. Each
phase starts with Opus turning the phase below into a task-level plan (files, tests first, commands)
and ends with Opus checking the diff against the gate. Durations are rough estimates.

### Phase 0: machine and truth (Sonnet, half a day)

- Before any model run, close browsers and heavy apps; aim for 6 GB free RAM. Run long jobs from a
  plain terminal, not inside a Claude Code session, which stops background jobs under memory
  pressure.
- Pull the candidate models. Ollama stores models on C: (25 GB free); set `OLLAMA_MODELS` to D: if
  space runs short.
- Correct the stale scope lines in README and REQUIREMENTS.
- Gate G0: each candidate returns schema-valid JSON on a one-alert smoke prompt; free RAM and VRAM
  recorded.

### Phase 1: WARDEN-Bench v2 (Opus designs, Sonnet builds, 3 to 4 days)

- AIT downloader entry with a pinned sha256 (Zenodo publishes md5; compute and pin sha256 on first
  download, as the existing datasets do) and selective extraction.
- Loaders: confirm the Apache loader reads AIT access logs; extend the SSH loader to `su`, `sudo`
  and PAM lines; keep file and line number per event for the label join.
- Label join and per-alert attack step.
- Linux and web detection content: relevant rules from Sigma's `rules/web` (45) and `rules/linux`
  (210, only those matching these log sources), plus threshold detectors that mirror common SIEM
  defaults. The aim is a realistic alert stream, not rules tuned to this attack.
- Asset inventory for the dataset from its `servers.yml`.
- Track W ingestion, benign baseline, benign alert generation.
- Manifest, grouped splits, freeze.
- Gate G1: counts table; at least 150 attack and 150 benign test alerts per track; 30 alerts
  hand-checked against the label join; manifest frozen with hashes. If Track W misses the count,
  add the own-machine capture; if it still misses, report Track W as secondary.

### Phase 2: typed facts and rule scoring (Opus spec and security tests, Sonnet builds, 3 days)

- Facts module, test-first, with a property test that injected strings can never add a value
  outside the vocabulary.
- Rule risk score with entity-window correlation; threshold tuned on dev; per-rule precision table.
- Review fast-path suppressions against dev benign alerts.
- Gate G2a: rule-only metrics on dev. This is the baseline the other methods must beat.

### Phase 3: ML v2 (Sonnet builds, Opus reviews leakage, 2 to 3 days)

- Feature frame, novelty retraining on benign only, two models, grouped validation, calibration,
  shortcut probe, per-alert top facts as an evidence item.
- Rename "anomaly" to "ML risk score" in the UI.
- Gate G2: dev F1 at least 0.85 on Track L, at least 0.75 across environments, ROC-AUC at least
  0.90. If missed, do error analysis before adding model complexity.

### Phase 4: multi-agent v2 (Opus leads, Sonnet plumbing, 5 to 6 days)

- Bake-off harness and model choice.
- Reduced Field Analyst, claim menus, checklists, proposer / challenger / judge, empty-search rule,
  differing retries, explicit abstention, blind and informed modes.
- Gate G3 on dev: schema-valid at least 98%; coverage at least 70%; F1 on decided alerts at least
  0.75; median at most 90 seconds per alert; `tests/security/test_boundary.py` still green; the
  injection suite no worse than before.
- Fallbacks if G3 is missed, in order: fewer roles (proposer plus judge); the next model from the
  bake-off; LoRA fine-tune of a 4B model on dev-split cases (Phase 7). A cloud model is not an
  option (ADR-022).

### Phase 5: fusion and deferral (Opus, 2 days)

- Stacking, conformal thresholds, gate integration, cascade mode.
- Gate G4 on the calibration split: accuracy on automated decisions at least 0.90 with at least 60%
  automated; missed-attack rate (attack alerts auto-closed ÷ all attack alerts) at most 2%. This is
  the quantity the conformal threshold bounds. It is not the share of auto-closed alerts that are
  attacks, which is a different number.

### Phase 6: frozen test run and report (Sonnet runs, Opus writes the analysis, 2 days)

- One run on the frozen test sets, overnight for the agents (about 300 alerts at 60 to 90 seconds
  each is 5 to 7.5 hours).
- Intervals, McNemar between methods, per-attack-step recall, latency, ablations (no facts, no
  challenger, no ML evidence), and a "what did not work" section.
- Point the dashboard at the measured results. Update README, ARCHITECTURE, TECH_DECISIONS, TASKS.

### Phase 7: optional

- QLoRA fine-tune of a small model with Unsloth (published tables put 4-bit training of a 9B model
  at about 6.5 GB VRAM), exported to GGUF for Ollama. Needs its own environment and an ADR.
- Re-run the injection suite and the LogInject check on v2.
- Microsoft GUIDE as an ML-only check on real incidents.

---

## 8. Risks and threats to validity

| Risk | Effect | Mitigation |
|---|---|---|
| Lab and simulated data are not a real SOC | Numbers will not transfer directly to production | Say so in the report; use the cross-scenario test as the headline |
| Environment shortcuts on Track W | Inflated ML accuracy | Feature bans, leave-one-source-out, shortcut probe |
| Sigma regression samples are circular for rules | Inflated rule recall | Rule recall from independent attack sets only |
| 16 GB RAM, 8 GB VRAM | Runs killed, slow agents | Phase 0 routine, one model for all roles, overnight runs, cascade |
| One local model run is noisy | Unstable agent numbers | Fixed seeds, cassette, intervals, a repeat on a subset |
| AIDA result not replicated; our agents see less | Agents land below target | Gate G3 and its fallbacks; the hybrid still works with a weaker agent |
| Dataset licences | Redistribution limits | Download by script, never commit; check each licence before use |
| Tuning on test | Invalid result | Test split frozen and run once; all tuning on dev and calibration |

## 9. Things not to do

- Do not present the 80% fixture as a result.
- Do not count `needs_human` as correct, and do not relax fail-closed checks to raise accuracy.
- Do not report plain accuracy alone on an imbalanced set.
- Do not split train and test by random rows.
- Do not add model ids to Python or prompts inline (CLAUDE.md rule 5).

---

## 10. Sources

1. Adobe, Living off the Land classifier: https://blog.developer.adobe.com/living-off-the-land-lotl-classifier-open-source-project-b167484c8187
2. Ongun et al., Living-Off-The-Land Command Detection Using Active Learning (LOLAL): https://dl.acm.org/doi/fullHtml/10.1145/3471621.3471858
3. Elastic, ProblemChild: https://www.elastic.co/blog/problemchild-detecting-living-off-the-land-attacks
4. Microsoft GUIDE community reproduction (quotes the paper baseline): https://github.com/MomoSalter/microsoft_security_incident_prediction
5. Rieger et al., LLMs for alert classification and prioritisation in SOCs, 2026: https://doi.org/10.1016/j.eswa.2026.133194
6. SecAlertBench: https://github.com/Dxsssu/SecAlertBench
7. Wei et al., CORTEX: https://arxiv.org/html/2510.00311
8. Tsegai et al., From Investigation Failures to Reliable SOC Agents (Alert-Bench, AIDA), 2026: https://arxiv.org/abs/2610.10608
9. Secondary summary of the AIDA per-model table: https://www.ertas.ai/blog/ai-for-soc-analysts-alert-triage
10. Hutchins et al., Multi-Source Cybersecurity Logs: An ATT&CK-Labeled Dataset and SLM Evaluation, 2026: https://arxiv.org/html/2606.18190
11. Sahin and Mert, Dual-Threshold Conformal Deferral for Trustworthy Security Alert Triage, 2026: https://doi.org/10.3390/electronics15184084
12. AIT Log Data Set V2.0: https://zenodo.org/records/5789064
13. AIT Alert Data Set: https://zenodo.org/records/8263181
14. NextronSystems evtx-baseline: https://github.com/NextronSystems/evtx-baseline
15. SigmaHQ quality assurance pipeline (good-log and regression tests): https://blog.sigmahq.io/sigmahq-quality-assurance-pipeline-d99eaba1760e
16. Qwen 3.5 on Ollama: https://ollama.com/library/qwen3.5
17. Foundation-Sec-8B-Instruct: https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Instruct
18. Unsloth, saving fine-tuned models to Ollama: https://unsloth.ai/docs/basics/inference-and-deployment/saving-to-ollama
