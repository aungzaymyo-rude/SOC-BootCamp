# Isolated Scenario Run Summary — `SC02_linux_endpoint` (B3)

- **Timestamp (UTC):** `20270101T104943Z`
- **Model / Endpoint:** `nvidia/nemotron-3.5-lightning:free` @ `https://openrouter.ai/api/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `27` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `2029.8s`
- **Research Snapshot Tag:** `SC02_linux_endpoint-B3-r1-20270101T104943Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=13, FP=0, TN=8, FN=3) |
| Accuracy / Balanced Accuracy | `0.875` / `0.9062` |
| Precision / Recall / F1 | `1.0` / `0.8125` / `0.8966` |
| Specificity (TNR) / FPR / FNR | `1.0` / `0.0` / `0.1875` |
| MCC / Macro-F1 | `0.7687` / `0.8693` |
| Brier (Raw → Final, Δ) | `0.1105` → `0.1286` (`-0.0181`) |
| ECE (Raw → Final, Δ) | `0.2279` → `0.1671` (`0.0608`) |
| Step-5 Calibration Caps (Helped / Hurt) | `14` (`0.5833`) · Helped `1` / Hurt `13` |
| Mean Latency / Avg Tokens | `82732.8 ms` / `9978.5` |
