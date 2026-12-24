# What happened during the frozen test runs

The runs follow `freeze.json` (commit `bb1f92c`). No result was read between runs. Anything that went differently from the
plan is listed here.

| Date | Event | What was done | Effect on results |
|---|---|---|---|
| 2026-12-24 | `real_web`, `ml`: stopped after about 25 minutes, before any result was written. The run held the 7 million log lines its alerts name in memory at once and had used 18 GB on a 16 GB machine. | Scoring outside `dev` now works in batches of about 20,000 lines. Model, thresholds and settings are unchanged. The run was started again with `--force-rerun` and is logged as forced. | None. The new code was compared with every ML and novelty test score already stored for `windows`, `ait_santos` and `real_alerts`: 4,240 of 4,240 are identical. Only the number of matches was printed. |
| 2026-12-24 | The PC restarted at about 07:36. `real_alerts`, `agents-informed` had answered 110 of 200 alerts; the second start of `real_web`, `ml` had not written a result. | Frozen files and model digests were checked again and were unchanged. Ollama was started with the same memory setting as before (`LLAMA_ARG_CACHE_RAM=0`). `agents-informed` was resumed at about 11:00 with `--force-rerun`, which keeps the answers already written; the other 90 alerts were answered then. `real_web`, `ml` was started again from the beginning at 12:08 with `--force-rerun` and finished at 13:50. Both are logged as forced. | None expected. No answer was replaced, and no result was read before resuming. |
