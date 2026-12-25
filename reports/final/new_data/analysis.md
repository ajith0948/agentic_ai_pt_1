# The unchanged system on recordings it had never seen

Run on 2026-12-25 with the plan in [PLAN.md](PLAN.md). "Right" is out of **all** alerts; an alert without an answer counts as wrong. Square brackets
are 95% intervals that resample whole groups.

| Suite | Alerts | ML | Agents | Combined | Attacks found (combined) | False alarms (combined) |
|---|---|---|---|---|---|---|
| Web requests | 300 | 76.7% [68.4, 85.0] | 76.3% [68.1, 83.8] | **80.0%** [72.5, 87.3] | 96/150 | 6/150 |
| Windows | 241 | 53.9% [33.0, 78.8] | 73.9% [60.9, 86.6] | **66.0%** [43.1, 92.0] | 131/137 | 76/104 |
| Server logs | 181 | 34.8% [15.7, 56.0] (109 without an answer) | 64.6% [44.9, 81.7] | **66.9%** [46.4, 84.8] | 23/31 | 52/150 |

## What it shows

- **On familiar data the system looked better than it is on new data.** ML fell from 80-85% to 35-77%.
- **Attacks are found, harmless alerts are the problem** on Windows and servers. A few harmless patterns repeat:
  - Windows: "Elevated System Shell Spawned" and "Use Short Name Path in Command Line" make 60 of the 76 false alarms. ML calls all 60 attacks.
  - Servers: "SSH login succeeded" (30) and mail login failures (18) make 48 of the 52.
- On web requests it is the other way round: few false alarms, but a third of the attacks are missed.

## What followed

1. A web layer built for unseen sources ([general/PLAN.md](../general/PLAN.md), ARCHITECTURE §17.13).
2. **Site memory** for every kind of alert. No model can know that a certain shell start is normal in one office; its people can. Their answers are
   kept per pattern (rule and typed facts). Simulated afterwards on these recordings, with people answering random other alerts of the same suite
   and 20 random orders, password guessing found by counting never being overruled:

| Earlier answers by people | Windows, right | Attacks missed | Servers, right | Attacks missed |
|---|---|---|---|---|
| none | 66.0% | 6 of 137 | 66.9% | 8 of 31 |
| 50 | 79.3% | 6 | 70.1% | 8 |
| 300 | 81.1% | 6 | 81.0% | 8 |
| 1,000 | 86.7% | 6 | 83.5% | 8 |

This is a simulation on data already seen, and it takes people's answers as correct. On Windows, attacks and harmless alerts come from different
computers, so "no more attacks missed" is only partly shown there; the server logs hold both on the same machines.
