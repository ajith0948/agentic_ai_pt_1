# Third round for the web layer: plan

Written 2026-12-25, 19:22, after the second test missed the goal ([results_2.md](results_2.md)) and before any source below was downloaded. Of
the new sources only the public description had been read. This is the third test on fresh sources. All three are reported, whatever they show, and
the first two are not scored again.

## What changes, and why it should hold elsewhere

1. **Hard signs.** In the second test standard patterns of the OWASP rule set fired on all 45 header injections, named scanners and path traversals,
   and ML overruled them. A pattern becomes a hard sign, and its hit is an attack, only if real people almost never trigger it: at most 3 of about
   38,000 requests recorded on 329 real web sites, half of them picked because they look unusual, and at most 1% of the harmless requests of the
   learning sources. The choice looks at harmless traffic only, so it is not fitted to any set of attacks.
2. **Signs the build had left out:** serialized PHP, Java and .NET objects, sums inside a template mark (`${12+34}`), inner addresses written as a
   number, backup names, tokens without a signature, unusual methods. Each must pass the same limit.
3. **Learning** adds the three sources of the second test. A harmless row that holds a hard sign is left out of learning: it is mostly a wrong label.
4. **Limits** for "ML is sure" are set again with each source left out, now thirteen.

## The new sealed sources

| Source | What it is | Part |
|---|---|---|
| `puyang2025/waf_data_v2` (Hugging Face, MIT), the file `heldout` | full requests, several labels | main number |
| `SecureAI-SE/http-attack-requests` (Hugging Face, CC BY 4.0), `test` | real requests with one value replaced by an attack | main number |
| `vyykaaa/dataset-web-attack` (Hugging Face), `test` | raw requests with a kind of attack | main number |
| `netgoat-ai/WAF-Bench` (Hugging Face, CC BY 4.0) | 77 requests made by hand, with traps for false alarms | beside: too small |
| Zenodo 17178461 (CC BY 4.0) | attacks that ModSecurity blocked on a production server in 30 days | beside: attacks only, and labelled by the rule set the hard signs come from |
| open-appsec, sealed sites that neither test used | real people | beside: harmless only |

## The test

As before: 300 requests a source, half attacks, at most a few per group, harmless ones half from those that look unusual. Copies of learning requests
are left out. A source that turns out to hold fewer than 100 fresh requests of a label is reported beside. The model, patterns, prompt, limits and
code are committed with their hashes, then everything is answered once.

**Goal:** at least 80% right on each main source. Labels are taken as they are; errors found later are described, not corrected.

Settled later, before the new sources were opened:

- Pattern 931100, an address whose server is a plain number, met the limits (0 real hits, 0.96% of the other harmless requests) but was left out by
  hand: the real sites are public ones and cannot show that offices send such addresses every day.
