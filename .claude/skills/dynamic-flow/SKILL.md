---
name: dynamic-flow
description: Use when the user says "dynamic flow", "dynamic workflow", "use the agents under you", "use your team", or asks for WARDEN tasks (V0.1, "next task") to be done by Sonnet and Haiku agents. Opus directs, at most 2 Sonnet managers, a few Haiku workers, lowest token use.
argument-hint: "[task ids, e.g. V0.1 or 'next']"
---

# Dynamic flow

You are the director. Agents write the code. Usage is limited, so token use decides every choice here, even when ultracode is on.

| Role | Model | Does |
|---|---|---|
| Director (you, the only Opus) | session model | Picks tasks, sets the size, reviews, ticks TASKS.md, rescues |
| Manager, at most 2 | Sonnet | Plans, checks, does the harder code |
| Worker, at most 3 (2 each with two managers) | Haiku, rarely Sonnet | One small, fully specified order |

If the session is not on Opus, say so once and continue if the user agrees.

## Before a run

1. Start only when the user says to. Being asked about the plan is not a go.
2. Find the first unticked `V*` task whose **Depends** are all ticked. Grep for its heading and Read only that section. Do not read TASKS.md or ARCHITECTURE.md whole.
3. If `git log` shows no commits, or there are uncommitted changes from other work, ask the user about committing first. Without a baseline you cannot review or undo what agents do.
4. Choose the smallest size that fits:

| Size | When | Agents |
|---|---|---|
| none | Gate (`G*`), a review, ticking a box, a question | 0, do it yourself |
| `solo-haiku` | Mechanical: config, docs, hashes, a clear one-file change | 1 |
| `solo-sonnet` | **The default.** Most Sonnet tasks, most 🛡 tasks | 1 |
| `team` | Three or more separable pieces, each large enough to be worth a fresh start | 3 to 5 |

A team pays for a plan, a check and a cold start per worker. Use it for independent files such as separate parsers, not for one connected change.

5. Run two tasks together only if both are ready and share no file. Otherwise run one.
6. Tell the user in one line: the task, the size and the number of agents.

## Run

```
Workflow({ name: "warden-flow", args: { tasks: [
  { id: "V0.1", size: "solo-sonnet", files: ["config/models.yaml", "..."], note: "optional extra guidance" }
] } })
```

- `files` is the task's **Files** list, plus any documentation the task says to update.
- For work that is not in TASKS.md, use a short name as `id` and describe the job in `brief`.
- Pass `args` as real JSON, not a string. Do not write a new script; this one enforces the caps.
- Do not poll. The result arrives by itself.

## After a run

1. Run the task's **Done when** command yourself, piped through `tail -15`. An agent's "passed" is a claim until you have seen it.
2. Look at `git diff --stat`. Question any file in `outside_scope`.
3. For 🛡 tasks, and tasks TASKS.md gives to Opus, read the diff of the security code and its tests before accepting.
4. Tick the box and add the `> Status:` line only if the check passed.
5. Report in a few lines: the result, what is next, and any **USER RUNS** command to paste. Then stop. Start the next task only if the user already asked for more than one.

Never commit or push unless the user asks.

## When something fails

- `needs_director`: read `problems` first, then only the files involved.
- If the instructions were unclear, relaunch once as `solo-sonnet` with the answer in `note`.
- If that fails too, fix it yourself. Do not launch a third time.
- A failed gate: follow the fallback in IMPLEMENTATION_PLAN §1.2. Never loosen a check.
- `stopped`, or the usage limit was reached: leave the box unticked, say what is unfinished, and continue after the reset. In the same session, relaunch with `resumeFromRunId`.

## Hard limits

- At most 2 tasks per run, 4 workers working at once and 8 agents per run.
- One Opus only. Never start an Opus agent.
- No agents for work you can finish in two or three tool calls.
- No extra reviewers, judges or research agents unless the user asks.
