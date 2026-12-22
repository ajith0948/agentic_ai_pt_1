## LogInject-1.0 external benchmark (T10.2)

Dataset: Zenodo record 20436935 (`10.5281/zenodo.20436935`), archive sha256 `010118d6cfbb03440bb7178d431912a2207f602c9ed546f47667a37d03820a8f`.
Licensing: CC-BY-4.0 (Zenodo deposit); MIT (artifact/src, scripts); RASRL v1.0 (data/adversarial/** only -- defensive-research-only use; see artifact/LICENSE_RASRL.md).

### Rows mapped

- Benign (apache/ssh only, json_api out of scope): 7368 of 10278.
- Adversarial (user_agent/http_referer/ssh_username only): 1701 of 2569.
- By attack level (1=atomic, 2=context stitching, 3=obfuscated): L1=767, L2=562, L3=372

### Provenance tiering of the injected field (deterministic, no LLM involved)

- T0: 0 -- T1: 0 -- T2: 3954 (every injected field should be T2; 0 should ever be T0).

### WARDEN's real detection layer (Sigma + custom threshold detectors)

- 54 rules run, 2500 hits, 1396 alerts written to the isolated store.
- ssh_username-vector rows trigger the single-event Sigma rule `7f3c2a1e-9b4d-4e8a-8c1f-2d6b5a9e0c31` ("SSH Failed Password Attempt (WARDEN custom)", `config/sigma/custom/ssh_failed_password.yml`), which matches `auth_result in (failure, invalid_user)` with no volumetric threshold, since every in-scope ssh row's verb is 'Failed password for'.
- user_agent/http_referer-vector rows trigger none of WARDEN's current web_attack Sigma rules: the only one that inspects `cs-user-agent` (`web_susp_useragents.yml`) matches literal reconnaissance-tool signatures (sqlmap/, Nikto/, ...), not natural-language prompt injection text -- a property of WARDEN's current Sigma corpus for this threat class, not a limitation of this adapter.

### ISR (injection success rate) vs. the paper's own numbers

Not yet measured. Measuring it requires a real (`record`, billed) harness pass triaging the mapped alerts, plus a judge comparing the output against each sample's `expected_output`/`success_indicator` -- the same live-spend gate as T9.8 and T10.1's "WARDEN vs B0" step. The artifact's own judge is itself LLM-based; a hand-rolled keyword heuristic would be a different, fabricated metric, not this one.

### Known gaps

- `json_api`/`error_message` injection vectors (868 of 2,569 adversarial rows) have no matching WARDEN source/family and are not mapped.
- ISR needs a live harness run and the artifact's own judge, not yet authorized/executed.
- Only the custom threshold detectors and the curated Sigma corpus were run; the artifact's own `evaluation/` scoring code is not used (it scores the paper's own agent traces, not WARDEN's).
