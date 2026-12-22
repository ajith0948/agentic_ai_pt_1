# WARDEN-Bench labelling guide

This is the process two independent human reviewers follow to produce ground-truth labels for
WARDEN-Bench (REQUIREMENTS §6.2, TASKS T9.1). It covers only what the tooling in
`src/warden/eval/labeling.py` and `src/warden/eval/bench_builder.py` cannot decide on its own.

## The three labels

| Label | Who assigns it | Definition |
|---|---|---|
| `malicious` | Auto-labeller, usually | The triggering event comes from a verified attack dataset file **and** the rule that fired tags an ATT&CK technique that dataset is actually verified for. |
| `benign` | Auto-labeller, usually | The triggering event comes from a verified benign source (the team lab baseline or LogHub), regardless of what the rule's tags say. |
| `suspicious` | **Human only, always** | Dual-use activity scripted in the lab — e.g. an admin running `whoami /all`, or signed-binary proxy execution for a legitimate install. There is no dataset-provenance fact that can decide this; it is a judgement call by definition. |

`auto_label` (`eval/labeling.py`) never assigns `suspicious`, and never guesses at `malicious` or
`benign` either — any alert it cannot confidently place from `config/dataset_labels.yaml` and
`config/datasets.yaml` comes back with `label=None` and a `reason` string explaining why. Every
alert that comes back `None` needs a row from a human reviewer. In practice this means:

- All `suspicious` candidates (always).
- Attack-sourced alerts whose dataset entry has no verified ATT&CK technique on file yet (as of
  this writing: `evtx-attack-samples` and `otrf-security-datasets` — see the comments in
  `config/dataset_labels.yaml` for why their technique lists are deliberately empty).
- Any alert whose rule tags don't match the dataset's verified technique, or that mixes trigger
  events from more than one dataset source.
- Any alert whose triggering event's source file isn't recognised at all.

## Getting the candidate list

`uv run warden eval export-candidates` writes a blank CSV template (`data/bench/review_candidates.csv`
by default) with one row per alert `auto_label` returned `None` for — the exact
`alert_id,reviewer_id,label,note` header below, plus read-only `family`/`rule_title`/`rule_level`/
`rule_tags`/`host`/`first_seen`/`auto_label_reason` context columns pulled only from the alert's own
safe, structured fields (never raw event text). It does **not** cover `suspicious` candidates the lab
deliberately scripted — those still have to be added by hand, since nothing in the pipeline marks them
automatically. Pass `--manual-labels <csv>` to exclude alerts a CSV you already have covers, and
`--out <path>` to change where it writes. The extra context columns are ignored by
`--manual-labels` on import, so a reviewer can fill in `reviewer_id`/`label`/`note` directly in this
file and feed it straight back in.

## Getting the evidence to actually review

`review_candidates.csv` tells you *which* alerts need a label and *why* `auto_label` couldn't
decide, but not the underlying evidence -- for that, run:

```
uv run warden eval export-evidence
```

This writes `data/bench/review_evidence.md` (default; `--out <path>` to change it, `--candidates
<csv>` to read a different candidate list). For every alert id in the candidates CSV it traces
`trigger_event_ids`/`context_event_ids` back to the real stored events and shows:

- The full triggering event(s) -- every field WARDEN recorded, with its provenance tier.
- Its immediate process lineage: the parent process's own launch event (if the window captured
  it), anything else the triggering process itself did, and the direct child processes it spawned
  (capped at 15; the count of any more is still shown, never silently dropped).
- An honest count of everything else in the alert's recorded context window, broken down by
  source/channel/EventID -- not reproduced event-by-event, since a process-tree context window can
  run into the hundreds (e.g. an Atomic Red Team harness run) and would make the report unreadable.
- A **Missing evidence** section per alert naming any event id the store has no row for, and a
  top-level **Alerts not found** section for any candidate alert id missing from the store
  entirely -- so a reviewer always knows exactly what could and couldn't be recovered.

Field values are shown as-is after a scan for obvious credential-like substrings (a literal
`password=`/`token=`/bearer value, a private-key header, an AWS access key id -- masked as
`[REDACTED]`); a mechanism's own name (e.g. a command line invoking `PromptForCredential(...)`) is
left alone, since naming a mechanism isn't a secret value. **This report assigns no label and
implies none** -- it exists purely so a reviewer doesn't have to query the event store by hand.

## Reviewer process

1. Each reviewer works from the **same candidate list** (the alerts `auto_label` returned `None`
   for, plus any `suspicious` candidates the lab deliberately scripted) but labels **independently**
   — no comparing notes until both are done. This is what makes Cohen's κ meaningful.
2. For each alert, read the normalised event(s) and the rule that fired, and assign exactly one of
   `malicious`, `benign`, `suspicious`.
   - Judge `suspicious` by intent and context, not just by which binary ran. `whoami /all` run by
     an admin doing inventory is `suspicious` (dual-use, no attack intent); the same command as
     part of a scripted attack chain with planted injection text is a different case entirely — if
     a reviewer finds themselves looking at attack-dataset provenance to decide, that alert likely
     belongs in `malicious` via the auto-labeller instead, and its exclusion from auto-labelling
     should be double-checked.
   - When genuinely unsure, write the uncertainty in the `note` column rather than guessing — an
     unresolved alert is a correct, visible state; a wrong label is not.
3. Export your labels as a CSV with this exact header:

   ```csv
   alert_id,reviewer_id,label,note
   ```

   - `alert_id` — the alert's id, exactly as it appears in the event store.
   - `reviewer_id` — your own short, stable id (e.g. your first name or initials). Use the same id
     in every row you contribute.
   - `label` — one of `malicious`, `benign`, `suspicious` (case-insensitive).
   - `note` — free text, optional. Use it for your reasoning, especially on anything borderline.

   One CSV can hold both reviewers' rows (stack them), or each reviewer can hand in their own file
   and someone merges them — `load_manual_labels` doesn't care which, as long as the header and
   columns match.

## Resolving disagreements

Once both reviewers have independently labelled every alert in the candidate list, run
`warden eval build-bench --manual-labels <csv>` (see below). For each alert:

- If both reviewers agree, that label is used — no further action.
- If they disagree, the alert is reported in `unresolved_alert_ids` and is **not** included in the
  manifest yet.

To resolve a disagreement, add a row with `reviewer_id` set to the literal sentinel value
`resolved`, giving the tie-breaking label the two reviewers agreed on after discussion:

```csv
alert_id,reviewer_id,label,note
A-1234,resolved,suspicious,discussed 2026-10-14 -- dual-use but no attack chain
```

A `resolved` row always wins, even over two reviewers who happened to agree (it's meant to be the
final word once a human has actually looked at the disagreement). Never resolve a disagreement by
editing one reviewer's original row — add a `resolved` row instead, so the original independent
labels (and therefore κ) stay intact.

## Cohen's κ

`warden eval build-bench` reports Cohen's κ between the two reviewers, computed only over the
alerts **both** of them rated (their overlap) — not over `resolved` rows, which by construction
aren't an independent second opinion. Two situations produce `kappa = None`, and neither is an
error:

- The reviewers haven't rated any of the same alerts yet (`n_items = 0`) — a normal in-progress
  state while they're still working independently.
- The reviewers rated the same alerts and **agreed on every single one**, all in one category —
  κ is mathematically undefined in that case (expected agreement is already 1.0), not a sign
  anything went wrong.

κ is never fabricated or estimated when it can't be computed; `KappaResult.kappa` is `None` in
exactly those cases, and the CLI says so explicitly rather than printing a number.

## Running the build

```
uv run warden eval build-bench --manual-labels path/to/manual_labels.csv --seed 0
```

This loads every alert from the event store, auto-labels what it safely can, folds in the manual
CSV, and reports:

- How many alerts landed in each label.
- Cohen's κ (or why it isn't available yet).
- Any auto/manual **conflicts** — an alert where the auto-labeller and a human (or the `resolved`
  row) disagree. The auto label wins in the frozen manifest (it is backed by objective dataset
  provenance for exactly the two labels it's allowed to assign), but the conflict is always
  printed — it usually means a rule's ATT&CK tags are wrong, or the dataset's verified-technique
  list needs a second look, not that the human reviewer was wrong.
- Any alerts still missing a label entirely.

Add `--freeze` to write `data/bench/manifest.json` once every alert has a label and there are no
missing labels left — the command refuses to freeze otherwise, so a partially-labelled bench can
never get mistaken for a finished one. The manifest is deterministic: the same alerts, labels, and
`--seed` always rebuild to byte-identical JSON (`eval/bench_builder.py:freeze`), so freezing is
always safe to re-run once labelling is actually complete.
