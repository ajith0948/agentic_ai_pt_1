# Third round: each opened source left out

Written 2026-12-25 before the third set of sealed sources was opened. ML learned from the other sources only; the reader (`qwen3.5:9b`, prompt version
2, unchanged) learns nothing; the hard signs were chosen on harmless traffic of all of them. The limits were chosen on these 1,681 answers, so this is
a design check, not a proof. Balanced accuracy: the mean of attacks found and harmless requests left alone.

| Source left out | ML alone | Reader alone | **Combined** | Attacks found | False alarms |
|---|---|---|---|---|---|
| Popović and Vuletić | 89% | 88% | **94%** | 93% | 6% |
| BlazeHTTP | 84% | 94% | **93%** | 92% | 5% |
| open-appsec (real sites) | 83% | 97% | **93%** | 98% | 11% |
| vulnerable apps | 72% | 92% | **90%** | 85% | 5% |
| aiwaf | 86% | 85% | **88%** | 81% | 4% |
| payload lists | 92% | 84% | **88%** | 95% | 20% |
| wafworth | 75% | 80% | **80%** | 78% | 18% |
| ModSec-WP | 89% | 79% | **80%** | 96% | 36% |
| OJS | 74% | 74% | **80%** | 69% | 9% |
| SecAlertBench | 68% | 69% | **66%** | 85% | 52% |
| ECML/PKDD 2007 | 89% | 64% | **64%** | 98% | 70% |
| SR-BH 2020 | 63% | 39% | **59%** | 69% | 50% |
| mean | 80.3% | 78.8% | **81.3%** | | |

- Below -1.5 ML decides "harmless", above +2 "attack". That leaves 28% of the requests to the reader. All limits from -4 to -1 and from 1 to 3 lie
  within 1.5 points.
- The second test's weak kinds: SR-BH attacks found went from 31% to 69%, OJS from 59% to 69%.
- ECML's harmless requests are random letters. Half of the harmless ones drawn from SR-BH hold `sleep(15)` ([results_2.md](results_2.md)).
- The harmless open-appsec, BlazeHTTP and Popović requests here are few (16 to 28), as only those in the learning sample have a score.
