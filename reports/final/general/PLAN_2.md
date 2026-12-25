# Second round: a better design, tested on new sealed sources

Written 2026-12-25, 17:46, before any of the new sources was opened. The first round and its result stay as they are ([results.md](results.md)).

**Why a second round.** The combined answer was right on 80.3% on average but missed the goal on three of four sources. The four sources are now
known, so they can teach but no longer prove anything.

## What changes

1. ML learns from ten opened sources and from twice as many real sites (the open half of all 692). Its cut-off is set on sources left out.
2. The way ML and the readers are joined is chosen again on answers to requests of sources left out.
3. The second reader may no longer run out of space.

## New sealed sources

| Source | What it is |
|---|---|
| SR-BH 2020 (CC0), copy of the author's file on Hugging Face `mattebit/SR-BH2020-fix`, SHA-256 `9c73c90c…a910` as published | Requests from the open internet to a WordPress server, 12 days in 2020, labelled by its authors |
| OJS log (CC BY 4.0), [Zenodo 22661482](https://zenodo.org/records/22661482) | Requests to a journal system, 2026 |
| AI WAF dataset (MIT), Hugging Face `notesbymuneeb/ai-waf-dataset` `1b4d732`, SHA-256 `78a2aca0…6fcf` | Written requests: 25 kinds of attack, and harmless ones made to look suspicious |
| open-appsec sites that no earlier step used | Requests of real people on real sites; harmless only |

Rules fixed now: 300 requests per source, half attacks, drawn as in the first test (`web_sealed.draw`: even over kinds, half of the harmless ones
odd-looking, copies of learning requests left out). SR-BH: a request is harmless only if the original and the corrected labels both say so, and an
attack only if the original label says so. Main number: right out of all, combined, per source and as the mean of the first three. The harmless-only
source is reported beside it. Goal: at least 80% on each.

A fourth candidate (an SQL injection set on Mendeley Data) was dropped because its download is behind a bot check.

Settled when only the column names and label values were known, before any request was read:

- SR-BH's "dictionary-based password attack" is reported beside the main number: one request cannot show it (the rule of the first round).
- OJS keeps its four kinds of attack, also "csrf": a forged payment that looks like ordinary use, so most are expected to be missed.
- After the freeze, before any answer: the first draw of SR-BH held only 74 different harmless requests, because repeated requests were removed after
  drawing instead of before. The order was corrected and the sample drawn again.
