# Before the sealed test: each learning source left out

Written 2026-12-25 before any sealed source was opened. ML learned from the other sources only; 40 attacks and 40 harmless requests per source
(seed 3), spread over the groups; model `qwen3.5:9b`. The wording of the reader was chosen on seeds 1 and 2 of the same sources, so these numbers
are a design check, not a fresh proof. CSIC has harmless requests only and is not scored.

| Source left out | ML | First reader | Combined | Attacks found | False alarms |
|---|---|---|---|---|---|
| open-appsec (real sites) | 76.2% | 98.8% | **98.8%** | 39/40 | 0/40 |
| payload lists | 85.0% | 85.0% | **87.5%** | 35/40 | 5/40 |
| vulnerable apps | 70.0% | 90.0% | **85.0%** | 30/40 | 2/40 |
| ECML/PKDD 2007 | 78.8% | 65.0% | **83.8%** | 35/40 | 8/40 |
| SecAlertBench | 66.2% | 68.8% | **68.8%** | 33/40 | 18/40 |
| mean | 75.2% | 81.5% | **84.7%** | | |

**SecAlertBench stays below 80%.** Two thirds of its harmless alerts come from in-house applications that send raw SQL, and the same probe is
labelled "attack" in one alert and "harmless" in another. Only the site itself knows. Simulated on 240 of its development alerts (65.4% without
help), people's earlier answers (§17.13, site memory) give 69% after 300 answers, 77% after 1,000 and 82% after 2,000.
