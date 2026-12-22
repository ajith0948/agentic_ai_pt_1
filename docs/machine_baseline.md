# Machine baseline and candidate models (V0.4)

Measured 2026-12-22, 15:23 to 16:14 IST. Other applications were open and a model download was running, so
treat the times as pessimistic. Repeat with everything closed before any timed benchmark run.

## Machine

| Item | Value |
|---|---|
| OS | Windows 11 Home Single Language, build 26300 |
| CPU threads | 32 |
| RAM | 16,153 MB total, 4.7 to 5.5 GB free |
| GPU | NVIDIA GeForce RTX 5070 Laptop, 8,151 MiB, about 6,000 MiB free, driver 621.47 |
| Free disk | C: 56 GB, D: 174 GB |
| Ollama | 0.40.25, models in `C:\Users\<user>\.ollama\models` at the time of measuring |

## Candidates

| Tag | Size | Runs on | `ollama run --format json` | API, thinking off | One-alert smoke, 3 runs |
|---|---|---|---|---|---|
| `qwen3.5:9b` (Q4_K_M) | 6.6 GB | 13% CPU, 87% GPU | Final JSON valid, but printed after the thinking text; 91.3 s cold | Valid, 2.5 s warm, 34 tokens/s | 3 of 3 schema-valid; 31.8 s cold, 3.7 s warm |
| `qwen3.5:4b` (Q4_K_M) | 3.3 GB | 100% GPU | Final JSON valid, but printed after the thinking text; 8.9 s cold | Valid, 2.2 s warm, 74 tokens/s | 3 of 3 schema-valid; 16.5 s cold, 3.4 s warm |
| `qwen3:8b` | not pulled | – | not tested | not tested | not tested |
| Foundation-Sec-8B-Instruct, Q4 GGUF | not pulled | – | not tested | not tested | not tested |

`llama3.2:3b-instruct-q4_K_M` (2.0 GB), the model in `config/models.yaml` today, is also installed. It is not a
candidate and was not timed.

## Findings

- **Thinking is on by default** in both Qwen 3.5 models. The whole command-line output is then not valid JSON.
  Calls must turn it off (`think: false`) or read only the final message. V4.1 must set this explicitly.
- **The 9B model does not fit in free VRAM** with a 4,096-token context while other applications are open. Part of
  it runs on the CPU. A longer context will push more onto the CPU.
- **Schema-valid is not the same as correct.** The smoke alert was synthetic: 42 failed logins on 17 accounts in 3
  minutes from outside. The 9B model answered "benign" and the 4B model "attack", the same way in all 3 runs
  (temperature 0). One alert proves nothing about accuracy; V4.2 chooses the model by measurement.
