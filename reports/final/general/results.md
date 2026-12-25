# The web layer on sealed sources: the one fair test

Run once on 2026-12-25 with the frozen design ([freeze.json](freeze.json), plan in [PLAN.md](PLAN.md)). The sources were opened only after the freeze.
"Right" is out of **all** requests; no answer counts as wrong. Square brackets are 95% intervals that resample groups.

| Source | Requests | ML | Agents (first reader) | **Combined** | Attacks found | False alarms |
|---|---|---|---|---|---|---|
| BlazeHTTP | 300 | 71.7% [66, 76] | 90.7% [87, 94] | **79.0%** [74, 83] | 89/150 | 2/150 |
| ModSec-WP | 300 | 69.3% [61, 80] | 75.3% [57, 94] | **76.0%** [64, 89] | 120/150 | 42/150 |
| Popović and Vuletić | 300 | 85.0% [81, 89] | 85.3% [81, 89] | **86.7%** [83, 90] | 127/150 | 17/150 |
| wafworth | 258 | 70.9% [58, 79] | 81.4% [71, 89] | **79.5%** [67, 88] | 107/150 | 10/108 |
| **Mean of the four** | | **74.2%** | **83.2%** | **80.3%** | | |

Reported beside the mean, because they hold one label only:

| Source | ML | Agents | Combined |
|---|---|---|---|
| Real people on real web sites (open-appsec, harmless only) | 7 of 150 false alarms | 3 | **0** |
| Attacks rewritten by language models to get past detectors | 115 of 150 found | 141 | **126** |
| Brute force, seen one request at a time | 21 of 40 found | 15 | **1** |

## Against the goal

The goal was 80% for the combined answer on **each** source. **It is met on average and on one source of four; three are 0.5 to 4 points short.** ML
alone stays below 80%. The agents alone are above it on average, not on ModSec-WP.

## What went wrong

- **The second reader is too forgiving.** Where ML and the first reader differ (267 requests) it was right 151 times; the first reader alone would
  have been right 185 times. It dismissed 77 real attacks. On the learning sources it had looked better (83 of 115).
- **7 BlazeHTTP requests got no answer.** The second reader copied a long encoded payload until its reply was full. A person would have to look.
- **Weak kinds of attack:** abuse of an API or a login that looks like normal use, requests that make the server fetch an address, protocol tricks.
- **ModSec-WP false alarms:** its harmless requests are WordPress administration traffic that had already raised a rule.
- Brute force cannot be seen in one request. In the product, counting finds it (ARCHITECTURE §17.11).

## Known limits

- The open-appsec download had been unpacked incompletely (287 of 692 sites), so ML learned from fewer real sites than planned.
- In the design check, the word frequencies of the letter model had been counted on all learning sources, the left-out one included (no labels).
