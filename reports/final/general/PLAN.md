# A web-attack layer that works on data it has never seen: the plan

Written 2026-12-25, 14:10, before any sealed source below was opened.

**Why.** On recordings the project had never used, ML was right on 53.9% (Windows) and 76.7% (web), against 80-85% on familiar data. ML had
learned what its few data sets look like. The goal is now one field, **attacks in web requests**, done well on any source.

## Rules of the work

1. A design is judged only by leaving a **whole source** out of training and testing on it. A random split of one source proves nothing.
2. ML sees general attack knowledge (patterns of the OWASP Core Rule Set, decoding, shape of single values), not the look of a request:
   no host, address, header order, client name or request length.
3. The sealed sources are opened **once**, after models, prompts, limits and the combining rule are committed. Every one is reported.

## Sources

| Role | Source |
|---|---|
| Learning | SecAlertBench `dev` and `calibration`; open-appsec attack lists and the open half of its web sites; CSIC 2010; ECML/PKDD 2007; web-attack-prediction (12 vulnerable apps); HttpParamsDataset; GoTestWAF |
| **Sealed** | [BlazeHTTP](https://github.com/chaitin/blazehttp) `afc88a94` (raw requests, white and black); [ModSec-WP](https://zenodo.org/records/21872151) v2 (WordPress plug-in attacks); [Popović and Vuletić](https://data.mendeley.com/datasets/zhzd5j9ffy/2) v2 (and its attacks rewritten by language models); [wafworth](https://github.com/zentinelproxy/wafworth) `c24c0277`; the sealed open-appsec web sites |

CSIC "anomalous" requests are mostly typing errors in parameter names, not attacks. They are not used as attacks.

## The final test

- 300 requests per sealed source, half attacks, seeded, at most a few per group (site, attack type). Harmless requests are drawn half from those a
  simple keyword filter would raise, as in the first test. Exact copies of a learning request are left out.
- ModSec-WP brute force is reported on its own: one request cannot show it, counting requests does.
- **Main number:** right out of all alerts of the combined answer, per source and as the plain mean over sources. Goal: at least 80% on each.
- Also: ML alone, agents alone, attacks found, false alarms, no answer (counts as wrong), 95% intervals over groups.

## Known limits

- Some sealed payload lists share ancestors with the learning lists (SecLists and others). Overlap after removing copies is reported.
- The sealed ModSecurity log of the first test is not a main source: its labels come from the same rule set that ML now uses as knowledge.

## Added after the freeze, before any answer (2026-12-25)

The frozen design is in `freeze.json`. Only then was the format of the sealed files read, which settled these points:

- The **main sources** are BlazeHTTP, ModSec-WP, Popović and wafworth. The other two hold one label only, so they are reported beside the mean, not
  in it: the attacks of Popović rewritten by language models (attacks found) and the sealed open-appsec sites (false alarms on real people's requests).
- wafworth has 108 different harmless requests; all are taken. A test that expects "block" is an attack.
- ModSec-WP writes one line per rule hit; a request is taken once.
