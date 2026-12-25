# The web layer on sealed sources: second test

Run once on 2026-12-25 with the frozen second design ([freeze_2.json](freeze_2.json), plan in [PLAN_2.md](PLAN_2.md)). "Right" is out of **all**
requests. Square brackets are 95% intervals that resample groups. The first test is in [results.md](results.md) and stays as it is.

| Source | Requests | ML | Reader | **Combined** | Attacks found | False alarms |
|---|---|---|---|---|---|---|
| aiwaf | 300 | 85.7% [82, 90] | 84.7% [81, 89] | **85.3%** [81, 89] | 117/150 | 11/150 |
| OJS (a journal system) | 300 | 65.0% [51, 79] | 73.7% [60, 88] | **75.3%** [62, 90] | 88/150 | 12/150 |
| SR-BH 2020 (a WordPress site) | 300 | 55.7% [50, 61] | 40.3% [35, 46] | **40.7%** [36, 46] | 47/150 | 75/150 |
| **Mean of the three** | | **68.8%** | **66.2%** | **67.1%** | | |

Beside the mean, because they hold one label only: real people on 127 web sites never used before, **4 of 150 false alarms**; password guessing seen
one request at a time, 11 of 40 found (counting finds it in the product).

## Against the goal

**Missed.** The goal was 80% on each source. One of three reaches it, the mean is 67.1%, and SR-BH is worse than guessing. The first test had a mean
of 80.3%; both are fair tests, and the difference shows how much depends on the source.

## What went wrong

**Our misses.** These are real gaps:

| Kind of attack | Found |
|---|---|
| Command, script and SQL injection (SR-BH), script injection and command execution (OJS) | 99 of 104 |
| Path traversal | 9 of 15 |
| Objects smuggled into PHP (OJS) | 14 of 38 |
| A line break that adds a header (`%0ASet-cookie:`) | 4 of 15 |
| Probes such as `${268516+312944}` | 3 of 15 |
| Odd methods (`TRACK`, `UNLOCK`), backup names, scanners that give their own name (Nmap) | 2 of 45 |
| A foreign address in the path, changed form input | 4 of 30 |
| Forged payment that looks like ordinary use | 0 of 38: nothing in the request shows it |

ML has rarely seen these kinds, is "sure" that they are harmless, and the reader is then never asked.

**Wrong labels in SR-BH.** 72 of its 75 false alarms hold a call such as `sleep(15)` in the address, a database injection that the data set calls
normal. Our plan drew half of the harmless requests from those that look unusual, and that collects such errors. This was seen after the answers, so
the number above stands. Without those 72 requests SR-BH would still be poor: 75 of 78 harmless ones left alone, but 47 of 150 attacks found.

**The design check was too kind.** Leaving out one learning source had promised 83%. The learning sources hold mostly the same few kinds of attack, so
leaving one out does not show what happens with a kind that none of them has.
