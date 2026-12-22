# Quota snapshot (C-1)

**Status: NOT FILLED.** Every number below is a placeholder until a team member reads it from the
provider console. Do not copy numbers from the design documents into this table as if they were
measured. The design figures live in `TECH_DECISIONS.md` and are only an expectation.

Quotas are per Google Cloud project (Gemini) or per Groq organisation, and each team member uses
their own. Record the limit as the console shows it, plus the date and the name of the person who
read it.

## How to fill this in (day 1)

1. Run `uv run warden doctor --live --list-models`. It records which model ids each provider
   currently lists, and warns for any id in `config/models.yaml` that is missing.
2. Read the limits from the consoles: Gemini at `aistudio.google.com/rate-limit`, Groq at its
   console limits page, OpenRouter at its key/limits page.
3. Replace each `TBD` cell with the observed value, then fill in the date and reader.
4. If a model id is missing, update `config/models.yaml` in the same change.

## Snapshot

| Provider | Model (id as listed) | RPM | RPD | TPM | TPD | Reset rule | Read on (date) | Read by |
|---|---|---|---|---|---|---|---|---|
| gemini | gemini-3.5-flash-lite | TBD | TBD | TBD | n/a | midnight America/Los_Angeles | TBD | TBD |
| gemini | gemini-3.1-flash-lite | TBD | TBD | TBD | n/a | midnight America/Los_Angeles | TBD | TBD |
| gemini | gemini-3.8-flash (demo only) | TBD | TBD | TBD | n/a | midnight America/Los_Angeles | TBD | TBD |
| gemini | gemini-embedding-001 | TBD | TBD | TBD | n/a | midnight America/Los_Angeles | TBD | TBD |
| gemini | gemini-embedding-2 | TBD | TBD | TBD | n/a | midnight America/Los_Angeles | TBD | TBD |
| groq | openai/gpt-oss-20b | TBD | TBD | TBD | TBD | rolling 24 h | TBD | TBD |
| groq | openai/gpt-oss-120b | TBD | TBD | TBD | TBD | rolling 24 h | TBD | TBD |
| groq | meta-llama/llama-prompt-guard-2-86m | TBD | TBD | TBD | TBD | rolling 24 h | TBD | TBD |
| openrouter | openai/gpt-oss-120b:free (unverified id) | TBD | TBD | n/a | n/a | rolling 24 h (assumed) | TBD | TBD |

Notes:

- `n/a` means the provider does not publish that limit. `TBD` means nobody has read it yet.
- The embedding row and the OpenRouter id are placeholders in `config/models.yaml` as well.
  Confirm both before using them in an evaluation.
- Free-tier limits are not guaranteed and change without notice. Eval runs pin the exact model ids
  used and record them in the report (ARCHITECTURE §8.1).

## Live check, 2026-10-03 (automated, by the project team)

Read through the provider APIs with the project's free keys. These are facts about availability and
context, not quotas. The RPM/RPD/TPM/TPD cells above are still `TBD`, because only the consoles show
them.

| Provider | Model | Result | Input context |
|---|---|---|---|
| gemini | gemini-3.5-flash | answers (structured JSON) | 1,048,576 |
| gemini | gemini-3.5-flash-lite | answers | 1,048,576 |
| gemini | gemini-3.1-flash-lite | answers | 1,048,576 |
| gemini | gemini-2.5-flash | answers | 1,048,576 |
| gemini | gemini-3.1-pro-preview | HTTP 429 on the first request (not used) | 1,048,576 |
| gemini | gemini-2.5-pro | not found for this key (not used) | — |
| groq | openai/gpt-oss-120b | answers (structured JSON) | 131,072 |
| groq | openai/gpt-oss-20b | listed | 131,072 |
| groq | meta-llama/llama-prompt-guard-2-86m | answers with a probability string | 512 |

The OpenRouter route is unverified: no OpenRouter key is set.
