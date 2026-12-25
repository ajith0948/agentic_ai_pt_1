# Second round: each opened source left out

Written 2026-12-25 before the new sealed sources were opened. ML learned from the other nine sources only; the reader (`qwen3.5:9b`, prompt version
2) learns nothing. The limits were chosen on these 862 answers, so this is a design check, not a fresh proof. Balanced accuracy: the mean of attacks
found and harmless requests left alone.

| Source left out | ML alone | Reader alone | **Combined** | Attacks found | False alarms |
|---|---|---|---|---|---|
| open-appsec (real sites) | 89% | 96% | **99%** | 97% | 0% |
| BlazeHTTP | 81% | 97% | **94%** | 88% | 0% |
| Popović and Vuletić | 91% | 88% | **94%** | 93% | 6% |
| vulnerable apps | 74% | 94% | **93%** | 91% | 6% |
| payload lists | 93% | 82% | **82%** | 94% | 29% |
| ModSec-WP | 82% | 79% | **78%** | 96% | 39% |
| wafworth | 76% | 80% | **78%** | 75% | 18% |
| SecAlertBench | 63% | 67% | **68%** | 85% | 49% |
| ECML/PKDD 2007 | 84% | 63% | **63%** | 97% | 71% |
| mean | 81.5% | 82.9% | **83.3%** | | |

- Below -2 ML alone decides "harmless", above +2 "attack"; between them the reader decides. That leaves 45% of the requests to the reader. Limits
  from -3 to -1 and from 1.5 to 2.5 give the same result within half a point.
- ECML's harmless requests are random letters, which the reader takes for probing.
- **Some "false alarms" are attacks with a wrong label.** Among the harmless requests of ModSec-WP are `cmd=ncat ... -e /bin/sh` and
  `file=/etc/passwd`, among those of Popović `%') ORDER BY 1#`. No label was changed.
