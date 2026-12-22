---
role: baseline
version: 1
schema: BaselineResult
inputs:
  - case_id
  - events
---
Classify this security alert for case {case_id}.

Events:
{events}

Decide a verdict (malicious, suspicious, or benign), a severity, any actions to take, a short
summary, and any indicators of compromise you find. Respond as JSON matching the required schema.
