# Isolated Scenario Run Summary — `SC04_cloud_identity` (B3)

- **Timestamp (UTC):** `20270102T094547Z`
- **Model / Endpoint:** `nvidia/nemotron-3.5-lightning:free` @ `https://openrouter.ai/api/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `25` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `2792.2s`
- **Research Snapshot Tag:** `SC04_cloud_identity-B3-r1-20270102T094547Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=15, FP=0, TN=8, FN=1) |
| Accuracy / Balanced Accuracy | `0.9583` / `0.9688` |
| Precision / Recall / F1 | `1.0` / `0.9375` / `0.9677` |
| Specificity (TNR) / FPR / FNR | `1.0` / `0.0` / `0.0625` |
| MCC / Macro-F1 | `0.9129` / `0.9545` |
| Brier (Raw → Final, Δ) | `0.0744` → `0.0753` (`-0.0008`) |
| ECE (Raw → Final, Δ) | `0.2492` → `0.2537` (`-0.0046`) |
| Step-5 Calibration Caps (Helped / Hurt) | `3` (`0.125`) · Helped `0` / Hurt `3` |
| Mean Latency / Avg Tokens | `114976.8 ms` / `11519.5` |
