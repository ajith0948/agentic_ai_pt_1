# The web layer on sealed sources: third test

Run once on 2026-12-25 with the frozen third design ([freeze_3.json](freeze_3.json), plan in [PLAN_3.md](PLAN_3.md)). "Right" is out of **all**
requests; every request got an answer. Square brackets are 95% intervals that resample groups. The first two tests ([results.md](results.md),
[results_2.md](results_2.md)) stay as they are.

| Source | Requests | ML | Reader | **Combined** | Attacks found | False alarms | Independent of what we learn from? |
|---|---|---|---|---|---|---|---|
| vyykaaa (attacks on two training sites) | 300 | 81.0% [66, 92] | 92.0% [85, 97] | **91.7%** [84, 97] | 127/150 | 2/150 | **Yes** |
| SecureAI-SE | 300 | 94.0% [89, 97] | 96.3% [94, 98] | **98.3%** [97, 100] | 146/150 | 1/150 | Partly: the pages are those of CSIC 2010, which we learn from |
| puyang | 300 | 97.7% | 99.3% | 99.3% | 150/150 | 2/150 | **No. Does not count** |
| **Mean of the two that count** | | **87.5%** | **94.2%** | **95.0%** | | | |

Beside the mean:

| Source | Combined |
|---|---|
| WAF-Bench, 70 requests made by hand with traps for false alarms | 95.7%: 50 of 51 attacks found, 2 false alarms on 19 |
| Real people on 103 web sites never used before | 1 false alarm in 150 |
| Requests blocked by ModSecurity on a production server | 24 of 150 called attacks; see below |

## Against the goal

**Met:** at least 80% on each main source, also for ML alone and for the reader alone. The strongest single proof is vyykaaa with 91.7%.

## Checks made after the test, because the result looked too good

- **puyang is not a new source.** All 73,924 attacks and all 73,264 harmless addresses in the file are those of open-appsec, which we learn from. Its
  description did not say so. With it the mean would have been 96.4%.
- **SecureAI-SE** puts new attacks into CSIC 2010 requests, and we learn from CSIC. Of its 150 attacks 120 hold no value seen in learning; 116 of
  those were found.
- **vyykaaa** has a shortcut: most attacks go to one page that no harmless request goes to. Asked again with the same neutral page name everywhere and
  without host names, the system is right on the same 91.7%. 6 of its 150 attacks hold a value seen in learning.

## What it still misses

- **Probes for hidden files.** 64 of the 150 production requests come from search engines and similar crawlers, and in 41 others the path was masked by the
  publisher. Of the remaining 45 only 15 were found. The rest are requests such as `/backup.sql`, `/env.txt` or a random name ending in `.php`.
- **Password guessing seen one request at a time:** 1 of 8 (vyykaaa). In the product, counting finds it.
- **Attacks that look like ordinary use:** web cache deception 0 of 8 (vyykaaa), forged payments 0 of 38 (second test).

## All three tests together

| Test | Design | Sources that count | Combined, mean | Worst source |
|---|---|---|---|---|
| 1 | two readers | 4 | 80.3% | 76.0% |
| 2 | one reader, ML settles clear cases | 3 | 67.1% | 40.7% (half of its harmless sample carries wrong labels) |
| 3 | plus hard signs, learned from the first seven | 2 | 95.0% | 91.7% |

The third design was not tested on the sources of the second test, because it has learned from them. With each of twelve sources left out in turn it
reaches 81.3% on average ([learning_3.md](learning_3.md)). **So expect 80% to 95% on a new site, not 95%.** The next test needs requests of the place where
it will be used.
