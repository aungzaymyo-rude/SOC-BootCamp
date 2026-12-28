# Isolated Scenario Run Summary — `SC01_windows_endpoint` (B3)

- **Timestamp (UTC):** `20261228T100137Z`
- **Model / Endpoint:** `google/gemma-4-31b-it:free` @ `https://openrouter.ai/api/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `74` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `2014.3s`
- **Research Snapshot Tag:** `SC01_windows_endpoint-B3-r1-20261228T100137Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=14, FP=0, TN=8, FN=2) |
| Accuracy / Balanced Accuracy | `0.9167` / `0.9375` |
| Precision / Recall / F1 | `1.0` / `0.875` / `0.9333` |
| Specificity (TNR) / FPR / FNR | `1.0` / `0.0` / `0.125` |
| MCC / Macro-F1 | `0.8367` / `0.9111` |
| Brier (Raw → Final, Δ) | `0.0731` → `0.0993` (`-0.0262`) |
| ECE (Raw → Final, Δ) | `0.1583` → `0.2258` (`-0.0675`) |
| Step-5 Calibration Caps (Helped / Hurt) | `17` (`0.7083`) · Helped `1` / Hurt `16` |
| Mean Latency / Avg Tokens | `82504.0 ms` / `12124.0` |
