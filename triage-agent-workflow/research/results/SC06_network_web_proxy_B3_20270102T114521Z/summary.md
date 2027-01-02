# Isolated Scenario Run Summary — `SC06_network_web_proxy` (B3)

- **Timestamp (UTC):** `20270102T114521Z`
- **Model / Endpoint:** `nvidia/nemotron-3.5-lightning:free` @ `https://openrouter.ai/api/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `27` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `2609.5s`
- **Research Snapshot Tag:** `SC06_network_web_proxy-B3-r1-20270102T114521Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=15, FP=2, TN=6, FN=1) |
| Accuracy / Balanced Accuracy | `0.875` / `0.8438` |
| Precision / Recall / F1 | `0.8824` / `0.9375` / `0.9091` |
| Specificity (TNR) / FPR / FNR | `0.75` / `0.25` / `0.0625` |
| MCC / Macro-F1 | `0.713` / `0.8546` |
| Brier (Raw → Final, Δ) | `0.0933` → `0.0775` (`0.0159`) |
| ECE (Raw → Final, Δ) | `0.0675` → `0.1575` (`-0.09`) |
| Step-5 Calibration Caps (Helped / Hurt) | `8` (`0.3333`) · Helped `3` / Hurt `5` |
| Mean Latency / Avg Tokens | `107391.3 ms` / `10590.6` |
