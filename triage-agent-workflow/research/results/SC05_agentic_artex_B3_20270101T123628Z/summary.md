# Isolated Scenario Run Summary — `SC05_agentic_artex` (B3)

- **Timestamp (UTC):** `20270101T123628Z`
- **Model / Endpoint:** `nvidia/nemotron-3.5-lightning:free` @ `https://openrouter.ai/api/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `25` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `1461.0s`
- **Research Snapshot Tag:** `SC05_agentic_artex-B3-r1-20270101T123628Z`
- **LLM Coverage (Fair Metric):** `15/24` (`62.5%`) · Fallback Excluded: `9`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `15` (TP=15, FP=0, TN=0, FN=0) |
| Accuracy / Balanced Accuracy | `1.0` / `—` |
| Precision / Recall / F1 | `1.0` / `1.0` / `1.0` |
| Specificity (TNR) / FPR / FNR | `—` / `—` / `0.0` |
| MCC / Macro-F1 | `—` / `—` |
| Brier (Raw → Final, Δ) | `0.0155` → `0.0155` (`0.0`) |
| ECE (Raw → Final, Δ) | `0.1187` → `0.1187` (`0.0`) |
| Step-5 Calibration Caps (Helped / Hurt) | `0` (`0.0`) · Helped `0` / Hurt `0` |
| Mean Latency / Avg Tokens | `94251.3 ms` / `10326.1` |
